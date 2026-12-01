//! Tier-1 in-process C-ABI `tree-sitter` extractors + structural fallbacks.

use crate::model::{
    ExtractedCallSite, ExtractedFile, ExtractedImport, ExtractedSeamMarker, ExtractedSymbol, Lang,
    SeamMarkerKind, SeamRole, SymKind, sym_flags,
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
        || filename.ends_with(".spec.ts")
        || filename.ends_with(".spec.tsx")
        || filename.ends_with(".spec.js")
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
                calls: Vec::new(),
                seams: Vec::new(),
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

// ---------------------------------------------------------------------------
// Python Extractor
// ---------------------------------------------------------------------------

fn walk_python(ctx: &mut ParseCtx<'_>, node: Node<'_>) {
    let kind = node.kind();
    match kind {
        "decorated_definition" => {
            let mut decorators = Vec::new();
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() == "decorator" {
                    decorators.push(ctx.text(child).to_owned());
                } else if child.kind() == "function_definition"
                    || child.kind() == "class_definition"
                {
                    walk_python_def(ctx, child, &decorators);
                }
            }
            return;
        }
        "function_definition" | "class_definition" => {
            walk_python_def(ctx, node, &[]);
            return;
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
                        line,
                    });
                }
            }
            return;
        }
        "import_from_statement" => {
            let line = node.start_position().row as u32 + 1;
            let module = ctx
                .field_text(node, "module_name")
                .map(str::to_owned)
                .unwrap_or_default();
            let mut names = Vec::new();
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() == "dotted_name" || child.kind() == "aliased_name" {
                    let name_txt = if child.kind() == "aliased_name" {
                        ctx.field_text(child, "name").unwrap_or("")
                    } else {
                        ctx.text(child)
                    };
                    if name_txt != module && !name_txt.is_empty() {
                        names.push(name_txt.to_owned());
                    }
                }
            }
            if !module.is_empty() || !names.is_empty() {
                ctx.file.imports.push(ExtractedImport {
                    raw_module: module,
                    imported_names: names,
                    line,
                });
            }
            return;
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
                        let obj = ctx.field_text(func, "object").unwrap_or("").to_owned();
                        let attr = ctx.field_text(func, "attribute").unwrap_or("").to_owned();
                        let is_self = obj == "self" || obj == "cls";
                        check_python_call_seams(ctx, &attr, Some(&obj), node, line);
                        ctx.push_call(attr, Some(obj), line, is_self);
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_python(ctx, child);
    }
}

fn walk_python_def(ctx: &mut ParseCtx<'_>, node: Node<'_>, decorators: &[String]) {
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
        ctx.scope_stack.push(sym_idx);
        ctx.class_stack.push(sym_idx);
        if let Some(body) = node.child_by_field_name("body") {
            walk_python(ctx, body);
        }
        ctx.class_stack.pop();
        ctx.scope_stack.pop();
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

    ctx.scope_stack.push(sym_idx);
    if let Some(body) = node.child_by_field_name("body") {
        walk_python(ctx, body);
    }
    ctx.scope_stack.pop();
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
// Rust Extractor (handles `'a` lifetimes and raw strings via real tree-sitter!)
// ---------------------------------------------------------------------------

fn walk_rust(ctx: &mut ParseCtx<'_>, node: Node<'_>, in_pymethods: bool) {
    let kind = node.kind();
    match kind {
        "function_item" => {
            let line = node.start_position().row as u32 + 1;
            let name = ctx.field_text(node, "name").unwrap_or("").to_owned();
            if name.is_empty() {
                return;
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
            let is_pyfunction = attrs.iter().any(|a| a.contains("pyfunction")) || in_pymethods;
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

            ctx.scope_stack.push(sym_idx);
            if let Some(body) = node.child_by_field_name("body") {
                walk_rust(ctx, body, false);
            }
            ctx.scope_stack.pop();
            return;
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
                if kind == "mod_item" {
                    ctx.scope_stack.push(sym_idx);
                    if let Some(body) = node.child_by_field_name("body") {
                        walk_rust(ctx, body, false);
                    }
                    ctx.scope_stack.pop();
                    return;
                }
            }
            return;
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
                // Bind methods inside impl to existing struct/enum symbol if already declared, else create impl hub
                let target_idx = ctx
                    .file
                    .symbols
                    .iter()
                    .find(|s| {
                        matches!(s.kind, SymKind::Struct | SymKind::Enum | SymKind::Trait)
                            && s.name == ty_name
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
                ctx.class_stack.push(target_idx);
                if let Some(body) = node.child_by_field_name("body") {
                    walk_rust(ctx, body, impl_pymethods);
                }
                ctx.class_stack.pop();
                return;
            }
        }
        "use_declaration" => {
            let line = node.start_position().row as u32 + 1;
            let raw = ctx.text(node);
            for path in expand_rust_use_paths(raw) {
                ctx.file.imports.push(ExtractedImport {
                    raw_module: path,
                    imported_names: Vec::new(),
                    line,
                });
            }
            return;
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
                        let name = ctx.field_text(func, "name").unwrap_or("").to_owned();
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
                        let val = ctx.field_text(func, "value").unwrap_or("").to_owned();
                        let field = ctx.field_text(func, "field").unwrap_or("").to_owned();
                        ctx.push_call(field, Some(val.clone()), line, val == "self");
                    }
                    _ => {}
                }
            }
        }
        "method_call_expression" => {
            // tree-sitter-rust sometimes represents method calls as call_expression(field_expression) or method_call_expression
            let line = node.start_position().row as u32 + 1;
            let name = ctx.field_text(node, "name").unwrap_or("").to_owned();
            let recv = ctx.field_text(node, "value").map(str::to_owned);
            let is_self = recv.as_deref() == Some("self");
            ctx.push_call(name, recv, line, is_self);
        }
        "macro_invocation" => {
            let line = node.start_position().row as u32 + 1;
            let mac = ctx.field_text(node, "macro").unwrap_or("");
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
                    ctx.push_seam(SeamMarkerKind::Pyo3, short, owner, SeamRole::Provider, line);
                }
            }
        }
        "unsafe_block" => {
            let scope = ctx.current_scope();
            ctx.add_surface_flag(scope, sym_flags::UNSAFE_BLOCK);
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_rust(ctx, child, in_pymethods);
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

fn expand_braced_use(expr: &str, out: &mut Vec<String>) {
    if let Some(open) = expr.find('{')
        && let Some(close) = expr.rfind('}')
    {
        let prefix = expr[..open].trim().trim_end_matches("::");
        let inner = &expr[open + 1..close];
        let mut depth = 0usize;
        let mut start = 0usize;
        for (i, ch) in inner.char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    let part = inner[start..i].trim();
                    if !part.is_empty() && part != "self" {
                        let combined = if prefix.is_empty() {
                            part.to_owned()
                        } else {
                            format!("{prefix}::{part}")
                        };
                        expand_braced_use(&combined, out);
                    } else if part == "self" && !prefix.is_empty() {
                        out.push(prefix.to_owned());
                    }
                    start = i + 1;
                }
                _ => {}
            }
        }
        let tail = inner[start..].trim();
        if !tail.is_empty() && tail != "self" {
            let combined = if prefix.is_empty() {
                tail.to_owned()
            } else {
                format!("{prefix}::{tail}")
            };
            expand_braced_use(&combined, out);
        } else if tail == "self" && !prefix.is_empty() {
            out.push(prefix.to_owned());
        }
        return;
    }
    let clean = expr.split(" as ").next().unwrap_or(expr).trim();
    if !clean.is_empty() {
        out.push(clean.to_owned());
    }
}

// ---------------------------------------------------------------------------
// TypeScript / TSX / JavaScript Extractor (scope-aware: ZERO local var floods!)
// ---------------------------------------------------------------------------

fn walk_js_ts(ctx: &mut ParseCtx<'_>, node: Node<'_>, exported: bool) {
    let kind = node.kind();
    match kind {
        "export_statement" => {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                if child.kind() == "string" {
                    let line = node.start_position().row as u32 + 1;
                    ctx.file.imports.push(ExtractedImport {
                        raw_module: unquote_str(ctx.text(child)),
                        imported_names: Vec::new(),
                        line,
                    });
                } else {
                    walk_js_ts(ctx, child, true);
                }
            }
            return;
        }
        "import_statement" => {
            let line = node.start_position().row as u32 + 1;
            if let Some(src) = node.child_by_field_name("source") {
                let raw_module = unquote_str(ctx.text(src));
                let mut names = Vec::new();
                collect_js_import_names(ctx, node, &mut names);
                ctx.file.imports.push(ExtractedImport {
                    raw_module,
                    imported_names: names,
                    line,
                });
            }
            return;
        }
        "class_declaration" | "abstract_class_declaration" => {
            let name = ctx.field_text(node, "name").unwrap_or("").to_owned();
            if !name.is_empty() {
                let mut bases = Vec::new();
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    if child.kind() == "class_heritage" || child.kind() == "extends_clause" {
                        let txt = ctx.text(child);
                        for tok in txt.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '$')
                        {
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
                ctx.scope_stack.push(cls_idx);
                ctx.class_stack.push(cls_idx);
                if let Some(body) = node.child_by_field_name("body") {
                    walk_js_ts(ctx, body, false);
                }
                ctx.class_stack.pop();
                ctx.scope_stack.pop();
                return;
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
                ctx.push_symbol(
                    node,
                    name.clone(),
                    sym_kind,
                    format!("{} {name}", sym_kind.label()),
                    None,
                    flags,
                    Vec::new(),
                );
            }
            return;
        }
        "function_declaration" | "generator_function_declaration" => {
            let name = ctx.field_text(node, "name").unwrap_or("").to_owned();
            if !name.is_empty() {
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
                ctx.scope_stack.push(sym_idx);
                if let Some(body) = node.child_by_field_name("body") {
                    walk_js_ts(ctx, body, false);
                }
                ctx.scope_stack.pop();
                return;
            }
        }
        "method_definition" => {
            let name = ctx.field_text(node, "name").unwrap_or("").to_owned();
            if !name.is_empty() {
                let params = ctx.field_text(node, "parameters").unwrap_or("()");
                let is_async = ctx.text(node).trim_start().starts_with("async ");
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
                ctx.scope_stack.push(sym_idx);
                if let Some(body) = node.child_by_field_name("body") {
                    walk_js_ts(ctx, body, false);
                }
                ctx.scope_stack.pop();
                return;
            }
        }
        // Only emit module-scope `const`/`let`/`var` (NEVER local variables inside function bodies!)
        "lexical_declaration" | "variable_declaration" => {
            let is_module_scope = ctx.scope_stack.len() == 1;
            let mut cursor = node.walk();
            for decl in node.named_children(&mut cursor) {
                if decl.kind() != "variable_declarator" {
                    continue;
                }
                let name = ctx.field_text(decl, "name").unwrap_or("").to_owned();
                let value = decl.child_by_field_name("value");
                let is_arrow_or_fn = value.is_some_and(|v| {
                    matches!(
                        v.kind(),
                        "arrow_function" | "function_expression" | "function"
                    )
                });
                if is_module_scope && !name.is_empty() {
                    let sym_kind = if is_arrow_or_fn {
                        SymKind::Fn
                    } else {
                        SymKind::Const
                    };
                    let sig = if is_arrow_or_fn {
                        let params = value
                            .and_then(|v| ctx.field_text(v, "parameters"))
                            .unwrap_or("()");
                        format!("fn {name}{params}")
                    } else {
                        format!("const {name}")
                    };
                    let flags = if exported { sym_flags::PUBLIC } else { 0 };
                    let sym_idx =
                        ctx.push_symbol(node, name, sym_kind, sig, None, flags, Vec::new());
                    if let Some(val_node) = value {
                        ctx.scope_stack.push(sym_idx);
                        walk_js_ts(ctx, val_node, false);
                        ctx.scope_stack.pop();
                    }
                } else if let Some(val_node) = value {
                    walk_js_ts(ctx, val_node, false);
                }
            }
            return;
        }
        "call_expression" => {
            let line = node.start_position().row as u32 + 1;
            if let Some(func) = node.child_by_field_name("function") {
                match func.kind() {
                    "identifier" => {
                        let name = ctx.text(func).to_owned();
                        check_js_call_seams(ctx, &name, None, node, line);
                        ctx.push_call(name, None, line, false);
                    }
                    "member_expression" => {
                        let obj = ctx.field_text(func, "object").unwrap_or("").to_owned();
                        let prop = ctx.field_text(func, "property").unwrap_or("").to_owned();
                        check_js_call_seams(ctx, &prop, Some(&obj), node, line);
                        ctx.push_call(prop, Some(obj.clone()), line, obj == "this");
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_js_ts(ctx, child, false);
    }
}

fn collect_js_import_names(ctx: &ParseCtx<'_>, node: Node<'_>, out: &mut Vec<String>) {
    if (node.kind() == "identifier" || node.kind() == "import_specifier")
        && node.kind() == "import_specifier"
        && let Some(n) = ctx.field_text(node, "name")
    {
        out.push(n.to_owned());
        return;
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        collect_js_import_names(ctx, child, out);
    }
}

fn check_js_call_seams(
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
    if callee == "require" {
        if let Some(mod_path) = first_string_arg(ctx, args) {
            ctx.file.imports.push(ExtractedImport {
                raw_module: mod_path,
                imported_names: Vec::new(),
                line,
            });
        }
        return;
    }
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
            let mut cursor = args.walk();
            for ch in args.named_children(&mut cursor) {
                if ch.kind() == "arrow_function" || ch.kind() == "function_expression" {
                    walk_js_ts(ctx, ch, false);
                }
            }
            ctx.scope_stack.pop();
        }
    }
}

// ---------------------------------------------------------------------------
// Go Extractor
// ---------------------------------------------------------------------------

fn walk_go(ctx: &mut ParseCtx<'_>, node: Node<'_>) {
    match node.kind() {
        "import_spec" => {
            let line = node.start_position().row as u32 + 1;
            if let Some(path) = ctx.field_text(node, "path") {
                ctx.file.imports.push(ExtractedImport {
                    raw_module: unquote_str(path),
                    imported_names: Vec::new(),
                    line,
                });
            }
            return;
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
            return;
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
                ctx.scope_stack.push(sym_idx);
                if let Some(body) = node.child_by_field_name("body") {
                    walk_go(ctx, body);
                }
                ctx.scope_stack.pop();
                return;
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
            ctx.scope_stack.push(sym_idx);
            if let Some(body) = node.child_by_field_name("body") {
                walk_go(ctx, body);
            }
            ctx.scope_stack.pop();
            return;
        }
        "call_expression" => {
            let line = node.start_position().row as u32 + 1;
            if let Some(func) = node.child_by_field_name("function") {
                match func.kind() {
                    "identifier" => ctx.push_call(ctx.text(func).to_owned(), None, line, false),
                    "selector_expression" => {
                        let op = ctx.field_text(func, "operand").unwrap_or("").to_owned();
                        let fld = ctx.field_text(func, "field").unwrap_or("").to_owned();
                        ctx.push_call(fld, Some(op), line, false);
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_go(ctx, child);
    }
}

// ---------------------------------------------------------------------------
// C / C++ Extractor
// ---------------------------------------------------------------------------

fn walk_c_cpp(ctx: &mut ParseCtx<'_>, node: Node<'_>, in_extern_c: bool) {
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
                    line,
                });
            }
            return;
        }
        "linkage_specification" => {
            let is_c = ctx.text(node).contains("\"C\"");
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                walk_c_cpp(ctx, child, in_extern_c || is_c);
            }
            return;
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
                    walk_c_cpp(ctx, body, in_extern_c);
                    ctx.class_stack.pop();
                    ctx.scope_stack.pop();
                }
                return;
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
                ctx.scope_stack.push(sym_idx);
                if let Some(body) = node.child_by_field_name("body") {
                    walk_c_cpp(ctx, body, false);
                }
                ctx.scope_stack.pop();
                return;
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
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_c_cpp(ctx, child, in_extern_c);
    }
}

fn extract_c_fn_name(ctx: &ParseCtx<'_>, decl: Node<'_>) -> Option<String> {
    if matches!(
        decl.kind(),
        "identifier" | "field_identifier" | "qualified_identifier"
    ) {
        let raw = ctx.text(decl);
        return Some(raw.rsplit("::").next().unwrap_or(raw).to_owned());
    }
    if let Some(inner) = decl.child_by_field_name("declarator") {
        return extract_c_fn_name(ctx, inner);
    }
    let mut cursor = decl.walk();
    for ch in decl.named_children(&mut cursor) {
        if let Some(found) = extract_c_fn_name(ctx, ch) {
            return Some(found);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Java / C# Extractor
// ---------------------------------------------------------------------------

fn walk_java_cs(ctx: &mut ParseCtx<'_>, node: Node<'_>) {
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
                    line,
                });
            }
            return;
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
                ctx.scope_stack.push(cls_idx);
                ctx.class_stack.push(cls_idx);
                if let Some(body) = node.child_by_field_name("body") {
                    walk_java_cs(ctx, body);
                }
                ctx.class_stack.pop();
                ctx.scope_stack.pop();
                return;
            }
        }
        "method_declaration" | "constructor_declaration" => {
            if let Some(name) = ctx.field_text(node, "name").map(str::to_owned) {
                let txt = ctx.text(node);
                let is_test =
                    txt.contains("@Test") || txt.contains("[Fact]") || txt.contains("[Test]");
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
                ctx.scope_stack.push(sym_idx);
                if let Some(body) = node.child_by_field_name("body") {
                    walk_java_cs(ctx, body);
                }
                ctx.scope_stack.pop();
                return;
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
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_java_cs(ctx, child);
    }
}

// ---------------------------------------------------------------------------
// Ruby / PHP / Bash / JSON Extractors
// ---------------------------------------------------------------------------

fn walk_ruby(ctx: &mut ParseCtx<'_>, node: Node<'_>) {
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
                ctx.scope_stack.push(cls_idx);
                ctx.class_stack.push(cls_idx);
                if let Some(body) = node.child_by_field_name("body") {
                    walk_ruby(ctx, body);
                }
                ctx.class_stack.pop();
                ctx.scope_stack.pop();
                return;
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
                ctx.scope_stack.push(sym_idx);
                if let Some(body) = node.child_by_field_name("body") {
                    walk_ruby(ctx, body);
                }
                ctx.scope_stack.pop();
                return;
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
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_ruby(ctx, child);
    }
}

fn walk_php(ctx: &mut ParseCtx<'_>, node: Node<'_>) {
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
                ctx.scope_stack.push(cls_idx);
                ctx.class_stack.push(cls_idx);
                if let Some(body) = node.child_by_field_name("body") {
                    walk_php(ctx, body);
                }
                ctx.class_stack.pop();
                ctx.scope_stack.pop();
                return;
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
                ctx.scope_stack.push(sym_idx);
                if let Some(body) = node.child_by_field_name("body") {
                    walk_php(ctx, body);
                }
                ctx.scope_stack.pop();
                return;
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
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_php(ctx, child);
    }
}

fn walk_bash(ctx: &mut ParseCtx<'_>, node: Node<'_>) {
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
                ctx.scope_stack.push(sym_idx);
                if let Some(body) = node.child_by_field_name("body") {
                    walk_bash(ctx, body);
                }
                ctx.scope_stack.pop();
                return;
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
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_bash(ctx, child);
    }
}

fn walk_json(ctx: &mut ParseCtx<'_>, node: Node<'_>) {
    let fname = ctx.file.rel_path.rsplit('/').next().unwrap_or("");
    if !matches!(
        fname,
        "package.json" | "tauri.conf.json" | "mcp.json" | "Cargo.json"
    ) && !fname.contains("mcp")
    {
        return;
    }
    if node.kind() == "pair" {
        let key = ctx
            .field_text(node, "key")
            .map(unquote_str)
            .unwrap_or_default();
        if matches!(key.as_str(), "scripts" | "mcpServers" | "dependencies") {
            if let Some(val) = node.child_by_field_name("value") {
                let mut cursor = val.walk();
                for child in val.named_children(&mut cursor) {
                    if child.kind() == "pair"
                        && let Some(subk) = ctx.field_text(child, "key").map(unquote_str)
                    {
                        ctx.push_symbol(
                            child,
                            subk.clone(),
                            SymKind::Const,
                            format!("{key}.{subk}"),
                            None,
                            0,
                            Vec::new(),
                        );
                    }
                }
            }
            return;
        }
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        walk_json(ctx, child);
    }
}

// ---------------------------------------------------------------------------
// Structural Fallback Extractor (SQL, Proto, YAML, TOML, Markdown, Kotlin/Swift/Dart/Zig/Lua)
// ---------------------------------------------------------------------------

fn extract_structural_fallback(ctx: &mut ParseCtx<'_>) {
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
            Lang::Markdown => {
                if let Some(heading) = line.strip_prefix("# ") {
                    ctx.push_line_sym(heading.trim().to_owned(), SymKind::Module, line_no);
                }
            }
            Lang::Toml | Lang::Yaml => {
                if line.starts_with('[') && line.ends_with(']') {
                    let sec = line.trim_matches(|c| c == '[' || c == ']').to_owned();
                    ctx.push_line_sym(sec, SymKind::Module, line_no);
                }
            }
            _ => extract_generic_code_line(ctx, line, line_no),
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
