//! `syn 2.0`-based Rust Anti-Toy Benchmark Linter and Delta-Scoped AST Mutator.
//!
//! - Parses Rust benchmark files via `syn::parse_file` so comments cannot smuggle
//!   guards like `// AEGIS_BENCH_QUICK`.
//! - Resolves module-level `const`/`static` and local `let` integer bindings into
//!   Criterion `.sample_size(N)` calls.
//! - Rejects discarded results (`let _ =`, statement `.ok();`, in-loop `.ok()` / `drop()`),
//!   allocations inside Criterion timed closures (`vec!`, `format!`, `.clone()`,
//!   `Vec::with_capacity`, `String::from`, `.to_string()`, `.to_owned()`),
//!   `remove_dir_all`, `bench_hash`, and missing `black_box(...)` barriers.
//! - Provides bounded, `syn 2.0`-verified delta-scoped Rust mutation generation
//!   strictly within changed production lines, honoring explicit
//!   `// aese: equivalent_mutant(reason=...)` annotations.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use syn::visit::{self, Visit};
use syn::{
    BinOp, Expr, ExprCall, ExprIf, ExprLit, ExprMacro, ExprMatch, ExprMethodCall, Item, Lit, Local,
    Pat, Stmt, UnOp,
};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RustBenchLintFinding {
    pub rule_id: String,
    pub language: String,
    pub path: String,
    pub line: usize,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RustDeltaMutant {
    pub mutant_id: String,
    pub operator: String,
    pub line: usize,
    pub original_line: String,
    pub mutated_line: String,
    pub mutated_source: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RustMutantGenerationResult {
    pub valid_ast: bool,
    pub mutants: Vec<RustDeltaMutant>,
    pub equivalent_mutant_lines: Vec<usize>,
    pub error: Option<String>,
}

/// Mask comments and string/char literals with spaces while preserving newlines
/// so line-number anchor lookups never match text inside comments or strings.
fn mask_rust_comments_and_strings(source: &str) -> String {
    let bytes = source.as_bytes();
    let n = bytes.len();
    let mut out = bytes.to_vec();
    let mut i = 0usize;
    while i < n {
        let ch = bytes[i];
        // Line comment
        if ch == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            while i < n && bytes[i] != b'\n' {
                out[i] = b' ';
                i += 1;
            }
            continue;
        }
        // Nested block comment
        if ch == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            out[i] = b' ';
            out[i + 1] = b' ';
            i += 2;
            let mut depth = 1usize;
            while i < n && depth > 0 {
                if bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
                    out[i] = b' ';
                    out[i + 1] = b' ';
                    i += 2;
                    depth += 1;
                } else if bytes[i] == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                    out[i] = b' ';
                    out[i + 1] = b' ';
                    i += 2;
                    depth -= 1;
                } else {
                    if bytes[i] != b'\n' {
                        out[i] = b' ';
                    }
                    i += 1;
                }
            }
            continue;
        }
        // Raw string r#"..."# / br#"..."#
        if ch == b'r' || ch == b'b' {
            let start = i;
            let mut j = i + 1;
            let mut valid_raw = true;
            if ch == b'b' {
                if j < n && bytes[j] == b'r' {
                    j += 1;
                } else {
                    valid_raw = false;
                }
            }
            if valid_raw {
                let mut hashes = 0usize;
                while j < n && bytes[j] == b'#' {
                    hashes += 1;
                    j += 1;
                }
                if j < n && bytes[j] == b'"' {
                    j += 1;
                    let mut closed = false;
                    while j < n {
                        if bytes[j] == b'"' {
                            let mut matched = 0usize;
                            while j + 1 + matched < n
                                && matched < hashes
                                && bytes[j + 1 + matched] == b'#'
                            {
                                matched += 1;
                            }
                            if matched == hashes {
                                let end = j + 1 + hashes;
                                for slot in out.iter_mut().take(end).skip(start) {
                                    if *slot != b'\n' {
                                        *slot = b' ';
                                    }
                                }
                                i = end;
                                closed = true;
                                break;
                            }
                        }
                        j += 1;
                    }
                    if !closed {
                        for slot in out.iter_mut().take(n).skip(start) {
                            if *slot != b'\n' {
                                *slot = b' ';
                            }
                        }
                        i = n;
                    }
                    continue;
                }
            }
        }
        // Normal / byte string
        if ch == b'"' || (ch == b'b' && i + 1 < n && bytes[i + 1] == b'"') {
            if ch == b'b' {
                out[i] = b' ';
                i += 1;
            }
            out[i] = b' ';
            i += 1;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    if out[i] != b'\n' {
                        out[i] = b' ';
                    }
                    if out[i + 1] != b'\n' {
                        out[i + 1] = b' ';
                    }
                    i += 2;
                    continue;
                }
                let done = bytes[i] == b'"';
                if out[i] != b'\n' {
                    out[i] = b' ';
                }
                i += 1;
                if done {
                    break;
                }
            }
            continue;
        }
        // Char literal vs lifetime
        if ch == b'\'' && i + 2 < n {
            if bytes[i + 1] == b'\\' {
                let mut j = i + 2;
                while j < n && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                if j < n && bytes[j] == b'\'' {
                    for slot in out.iter_mut().take(j + 1).skip(i) {
                        *slot = b' ';
                    }
                    i = j + 1;
                    continue;
                }
            } else if bytes[i + 2] == b'\'' {
                out[i] = b' ';
                out[i + 1] = b' ';
                out[i + 2] = b' ';
                i += 3;
                continue;
            }
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn find_anchor_line(
    masked_lines: &[String],
    needle: &str,
    used_lines: &mut HashSet<(String, usize)>,
) -> usize {
    for (idx, line) in masked_lines.iter().enumerate() {
        if line.contains(needle) {
            let line_no = idx + 1;
            let key = (needle.to_string(), line_no);
            if used_lines.insert(key) {
                return line_no;
            }
        }
    }
    for (idx, line) in masked_lines.iter().enumerate() {
        if line.contains(needle) {
            return idx + 1;
        }
    }
    1
}

fn eval_const_i64(expr: &Expr, env: &HashMap<String, i64>, depth: usize) -> Option<i64> {
    if depth > 16 {
        return None;
    }
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Int(lit_int),
            ..
        }) => lit_int.base10_parse::<i64>().ok(),
        Expr::Paren(p) => eval_const_i64(&p.expr, env, depth + 1),
        Expr::Group(g) => eval_const_i64(&g.expr, env, depth + 1),
        Expr::Cast(c) => eval_const_i64(&c.expr, env, depth + 1),
        Expr::Block(b) if b.block.stmts.len() == 1 => {
            if let Some(Stmt::Expr(inner, None)) = b.block.stmts.last() {
                eval_const_i64(inner, env, depth + 1)
            } else {
                None
            }
        }
        Expr::Unary(u) => {
            let v = eval_const_i64(&u.expr, env, depth + 1)?;
            match u.op {
                UnOp::Neg(_) => v.checked_neg(),
                _ => None,
            }
        }
        Expr::Binary(b) => {
            let l = eval_const_i64(&b.left, env, depth + 1)?;
            let r = eval_const_i64(&b.right, env, depth + 1)?;
            match b.op {
                BinOp::Add(_) => l.checked_add(r),
                BinOp::Sub(_) => l.checked_sub(r),
                BinOp::Mul(_) => l.checked_mul(r),
                BinOp::Div(_) if r != 0 => l.checked_div(r),
                BinOp::Rem(_) if r != 0 => l.checked_rem(r),
                _ => None,
            }
        }
        Expr::Path(p) => {
            let ident = p.path.get_ident()?.to_string();
            env.get(&ident).copied()
        }
        Expr::Call(call) => {
            if let Expr::Path(p) = &*call.func
                && call.args.len() == 1
            {
                let segs = path_segments_str(&p.path);
                let tail = segs.last().map(String::as_str).unwrap_or("");
                if matches!(tail, "from" | "try_from") {
                    return eval_const_i64(call.args.first()?, env, depth + 1);
                }
            }
            None
        }
        Expr::MethodCall(mc) => {
            let m = mc.method.to_string();
            match m.as_str() {
                "into" if mc.args.is_empty() => eval_const_i64(&mc.receiver, env, depth + 1),
                "max" if mc.args.len() == 1 => {
                    let a = eval_const_i64(&mc.receiver, env, depth + 1)?;
                    let b = eval_const_i64(mc.args.first()?, env, depth + 1)?;
                    Some(a.max(b))
                }
                "min" if mc.args.len() == 1 => {
                    let a = eval_const_i64(&mc.receiver, env, depth + 1)?;
                    let b = eval_const_i64(mc.args.first()?, env, depth + 1)?;
                    Some(a.min(b))
                }
                "clamp" if mc.args.len() == 2 => {
                    let v = eval_const_i64(&mc.receiver, env, depth + 1)?;
                    let lo = eval_const_i64(&mc.args[0], env, depth + 1)?;
                    let hi = eval_const_i64(&mc.args[1], env, depth + 1)?;
                    if lo <= hi {
                        Some(v.clamp(lo, hi))
                    } else {
                        None
                    }
                }
                _ => None,
            }
        }
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum QuickGuardPolarity {
    None,
    Positive,
    Negative,
    RawEnvResult,
}

fn expr_contains_quick_literal(expr: &Expr) -> bool {
    struct LitFinder {
        found: bool,
    }
    impl<'ast> Visit<'ast> for LitFinder {
        fn visit_expr_lit(&mut self, node: &'ast ExprLit) {
            if let Lit::Str(s) = &node.lit
                && s.value() == "AEGIS_BENCH_QUICK"
            {
                self.found = true;
            }
        }
        fn visit_expr_macro(&mut self, node: &'ast ExprMacro) {
            if node.mac.tokens.to_string().contains("AEGIS_BENCH_QUICK") {
                self.found = true;
            }
            visit::visit_expr_macro(self, node);
        }
    }
    let mut finder = LitFinder { found: false };
    finder.visit_expr(expr);
    finder.found
}

fn is_falsy_str_lit(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Lit(ExprLit { lit: Lit::Str(s), .. })
            if matches!(s.value().trim().to_ascii_lowercase().as_str(), "" | "0" | "false" | "no" | "off")
    )
}

fn pat_is_falsy_str_lit(pat: &Pat) -> bool {
    match pat {
        Pat::Lit(pl) => matches!(
            &pl.lit,
            Lit::Str(s) if matches!(s.value().trim().to_ascii_lowercase().as_str(), "" | "0" | "false" | "no" | "off")
        ),
        Pat::Paren(pp) => pat_is_falsy_str_lit(&pp.pat),
        Pat::Reference(pr) => pat_is_falsy_str_lit(&pr.pat),
        _ => false,
    }
}

fn expr_is_positive_env_value(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => expr_is_positive_env_value(&p.expr),
        Expr::Group(g) => expr_is_positive_env_value(&g.expr),
        Expr::Reference(r) => expr_is_positive_env_value(&r.expr),
        Expr::Call(call) => {
            if let Expr::Path(p) = &*call.func
                && matches!(path_tail_ident(&p.path).as_deref(), Some("Ok" | "Some"))
            {
                return call.args.first().is_none_or(|arg| !is_falsy_str_lit(arg));
            }
            false
        }
        Expr::Lit(ExprLit {
            lit: Lit::Str(s), ..
        }) => !matches!(
            s.value().trim().to_ascii_lowercase().as_str(),
            "" | "0" | "false" | "no" | "off"
        ),
        _ => false,
    }
}

fn expr_is_negative_env_value(expr: &Expr) -> bool {
    match expr {
        Expr::Paren(p) => expr_is_negative_env_value(&p.expr),
        Expr::Group(g) => expr_is_negative_env_value(&g.expr),
        Expr::Reference(r) => expr_is_negative_env_value(&r.expr),
        Expr::Path(p) => matches!(path_tail_ident(&p.path).as_deref(), Some("None")),
        Expr::Call(call) => {
            if let Expr::Path(p) = &*call.func {
                match path_tail_ident(&p.path).as_deref() {
                    Some("Err") => return true,
                    Some("Ok" | "Some") => {
                        return call.args.first().is_some_and(is_falsy_str_lit);
                    }
                    _ => {}
                }
            }
            false
        }
        Expr::Lit(ExprLit {
            lit: Lit::Str(s), ..
        }) => matches!(
            s.value().trim().to_ascii_lowercase().as_str(),
            "" | "0" | "false" | "no" | "off"
        ),
        _ => false,
    }
}

struct MatchesMacroArgs {
    expr: Expr,
    pat: Pat,
    has_guard: bool,
}

impl syn::parse::Parse for MatchesMacroArgs {
    fn parse(input: syn::parse::ParseStream<'_>) -> syn::Result<Self> {
        let expr: Expr = input.parse()?;
        let _comma: syn::Token![,] = input.parse()?;
        let pat = Pat::parse_multi_with_leading_vert(input)?;
        let has_guard = if input.peek(syn::Token![if]) {
            let _if: syn::Token![if] = input.parse()?;
            let _guard: Expr = input.parse()?;
            true
        } else {
            false
        };
        let _trailing: Option<syn::Token![,]> = input.parse()?;
        if !input.is_empty() {
            return Err(input.error("unexpected trailing tokens in matches!"));
        }
        Ok(Self {
            expr,
            pat,
            has_guard,
        })
    }
}

fn pat_matches_positive_variant(pat: &Pat) -> bool {
    match pat {
        Pat::TupleStruct(pts) => {
            matches!(path_tail_ident(&pts.path).as_deref(), Some("Ok" | "Some"))
                && pts
                    .elems
                    .first()
                    .is_none_or(|inner| !pat_is_falsy_str_lit(inner))
        }
        Pat::Path(pp) => matches!(path_tail_ident(&pp.path).as_deref(), Some("Ok" | "Some")),
        Pat::Lit(pl) => matches!(&pl.lit, Lit::Bool(b) if b.value),
        Pat::Or(po) => !po.cases.is_empty() && po.cases.iter().all(pat_matches_positive_variant),
        Pat::Paren(pp) => pat_matches_positive_variant(&pp.pat),
        Pat::Reference(pr) => pat_matches_positive_variant(&pr.pat),
        _ => false,
    }
}

fn pat_matches_negative_variant(pat: &Pat) -> bool {
    match pat {
        Pat::TupleStruct(pts) => {
            matches!(path_tail_ident(&pts.path).as_deref(), Some("Err" | "None"))
        }
        Pat::Path(pp) => matches!(path_tail_ident(&pp.path).as_deref(), Some("Err" | "None")),
        Pat::Ident(pi) => pi.ident == "None",
        Pat::Lit(pl) => matches!(&pl.lit, Lit::Bool(b) if !b.value),
        Pat::Or(po) => !po.cases.is_empty() && po.cases.iter().all(pat_matches_negative_variant),
        Pat::Paren(pp) => pat_matches_negative_variant(&pp.pat),
        Pat::Reference(pr) => pat_matches_negative_variant(&pr.pat),
        _ => false,
    }
}

fn classify_quick_guard(
    expr: &Expr,
    quick_vars: &HashSet<String>,
    depth: usize,
) -> QuickGuardPolarity {
    if depth > 16 {
        return QuickGuardPolarity::None;
    }
    match expr {
        Expr::Paren(p) => classify_quick_guard(&p.expr, quick_vars, depth + 1),
        Expr::Group(g) => classify_quick_guard(&g.expr, quick_vars, depth + 1),
        Expr::Unary(u) if matches!(u.op, UnOp::Not(_)) => {
            match classify_quick_guard(&u.expr, quick_vars, depth + 1) {
                QuickGuardPolarity::Positive => QuickGuardPolarity::Negative,
                QuickGuardPolarity::Negative => QuickGuardPolarity::Positive,
                _ => QuickGuardPolarity::None,
            }
        }
        Expr::Path(p) => {
            if let Some(ident) = p.path.get_ident()
                && quick_vars.contains(&ident.to_string())
            {
                QuickGuardPolarity::Positive
            } else {
                QuickGuardPolarity::None
            }
        }
        Expr::Call(call) => {
            if let Expr::Path(p) = &*call.func {
                let tail = path_tail_ident(&p.path);
                if matches!(tail.as_deref(), Some("var" | "var_os"))
                    && call.args.iter().any(expr_contains_quick_literal)
                {
                    return QuickGuardPolarity::RawEnvResult;
                }
            }
            QuickGuardPolarity::None
        }
        Expr::MethodCall(mc) => {
            let recv_pol = classify_quick_guard(&mc.receiver, quick_vars, depth + 1);
            let m = mc.method.to_string();
            match recv_pol {
                QuickGuardPolarity::RawEnvResult => match m.as_str() {
                    "is_ok" | "is_some" => QuickGuardPolarity::Positive,
                    "is_err" | "is_none" => QuickGuardPolarity::Negative,
                    "ok" | "map" | "and_then" | "as_deref" | "as_ref" => {
                        QuickGuardPolarity::RawEnvResult
                    }
                    "unwrap_or" => {
                        if let Some(Expr::Lit(ExprLit {
                            lit: Lit::Bool(b), ..
                        })) = mc.args.first()
                            && !b.value
                        {
                            QuickGuardPolarity::Positive
                        } else {
                            QuickGuardPolarity::None
                        }
                    }
                    "map_or" => {
                        if let Some(Expr::Lit(ExprLit {
                            lit: Lit::Bool(b), ..
                        })) = mc.args.first()
                            && !b.value
                        {
                            QuickGuardPolarity::Positive
                        } else {
                            QuickGuardPolarity::None
                        }
                    }
                    _ => QuickGuardPolarity::None,
                },
                _ => QuickGuardPolarity::None,
            }
        }
        Expr::Let(el) => {
            let rhs_pol = classify_quick_guard(&el.expr, quick_vars, depth + 1);
            if rhs_pol == QuickGuardPolarity::RawEnvResult {
                if pat_matches_positive_variant(&el.pat) {
                    return QuickGuardPolarity::Positive;
                }
                if pat_matches_negative_variant(&el.pat) {
                    return QuickGuardPolarity::Negative;
                }
            }
            QuickGuardPolarity::None
        }
        Expr::Binary(b) => match b.op {
            BinOp::And(_) => {
                let l = classify_quick_guard(&b.left, quick_vars, depth + 1);
                let r = classify_quick_guard(&b.right, quick_vars, depth + 1);
                if l == QuickGuardPolarity::Positive || r == QuickGuardPolarity::Positive {
                    QuickGuardPolarity::Positive
                } else {
                    QuickGuardPolarity::None
                }
            }
            BinOp::Eq(_) => {
                let l = classify_quick_guard(&b.left, quick_vars, depth + 1);
                let r = classify_quick_guard(&b.right, quick_vars, depth + 1);
                let other = if l == QuickGuardPolarity::RawEnvResult {
                    Some(&*b.right)
                } else if r == QuickGuardPolarity::RawEnvResult {
                    Some(&*b.left)
                } else {
                    None
                };
                match other {
                    Some(rhs) if expr_is_positive_env_value(rhs) => QuickGuardPolarity::Positive,
                    Some(rhs) if expr_is_negative_env_value(rhs) => QuickGuardPolarity::Negative,
                    _ => QuickGuardPolarity::None,
                }
            }
            BinOp::Ne(_) => {
                let l = classify_quick_guard(&b.left, quick_vars, depth + 1);
                let r = classify_quick_guard(&b.right, quick_vars, depth + 1);
                let other = if l == QuickGuardPolarity::RawEnvResult {
                    Some(&*b.right)
                } else if r == QuickGuardPolarity::RawEnvResult {
                    Some(&*b.left)
                } else {
                    None
                };
                match other {
                    Some(rhs) if expr_is_negative_env_value(rhs) => QuickGuardPolarity::Positive,
                    Some(rhs) if expr_is_positive_env_value(rhs) => QuickGuardPolarity::Negative,
                    _ => QuickGuardPolarity::None,
                }
            }
            _ => QuickGuardPolarity::None,
        },
        Expr::Macro(mac) => {
            let tail = path_tail_ident(&mac.mac.path);
            if tail.as_deref() == Some("matches")
                && let Ok(parsed) = syn::parse2::<MatchesMacroArgs>(mac.mac.tokens.clone())
                && !parsed.has_guard
                && classify_quick_guard(&parsed.expr, quick_vars, depth + 1)
                    == QuickGuardPolarity::RawEnvResult
            {
                if pat_matches_positive_variant(&parsed.pat) {
                    return QuickGuardPolarity::Positive;
                }
                if pat_matches_negative_variant(&parsed.pat) {
                    return QuickGuardPolarity::Negative;
                }
            }
            QuickGuardPolarity::None
        }
        _ => QuickGuardPolarity::None,
    }
}

fn arm_is_quick_only(pat: &Pat, scrutinee_pol: QuickGuardPolarity) -> bool {
    match scrutinee_pol {
        QuickGuardPolarity::RawEnvResult => pat_matches_positive_variant(pat),
        QuickGuardPolarity::Positive => {
            matches!(pat, Pat::Lit(pl) if matches!(&pl.lit, Lit::Bool(b) if b.value))
        }
        QuickGuardPolarity::Negative => {
            matches!(pat, Pat::Lit(pl) if matches!(&pl.lit, Lit::Bool(b) if !b.value))
        }
        QuickGuardPolarity::None => false,
    }
}

#[derive(Default)]
struct SampleSizeOutcomes {
    values: Vec<i64>,
    has_unknown: bool,
}

fn collect_non_quick_i64_values(
    expr: &Expr,
    env: &HashMap<String, i64>,
    quick_vars: &HashSet<String>,
    depth: usize,
) -> SampleSizeOutcomes {
    if depth > 16 {
        return SampleSizeOutcomes {
            values: Vec::new(),
            has_unknown: true,
        };
    }
    if let Some(v) = eval_const_i64(expr, env, depth) {
        return SampleSizeOutcomes {
            values: vec![v],
            has_unknown: false,
        };
    }
    match expr {
        Expr::Paren(p) => collect_non_quick_i64_values(&p.expr, env, quick_vars, depth + 1),
        Expr::Group(g) => collect_non_quick_i64_values(&g.expr, env, quick_vars, depth + 1),
        Expr::Cast(c) => collect_non_quick_i64_values(&c.expr, env, quick_vars, depth + 1),
        Expr::Block(b) => {
            if let Some(Stmt::Expr(tail, None)) = b.block.stmts.last() {
                collect_non_quick_i64_values(tail, env, quick_vars, depth + 1)
            } else {
                SampleSizeOutcomes {
                    values: Vec::new(),
                    has_unknown: true,
                }
            }
        }
        Expr::If(eif) => {
            let pol = classify_quick_guard(&eif.cond, quick_vars, 0);
            let mut out = SampleSizeOutcomes::default();
            if pol != QuickGuardPolarity::Positive {
                if let Some(Stmt::Expr(tail, None)) = eif.then_branch.stmts.last() {
                    let sub = collect_non_quick_i64_values(tail, env, quick_vars, depth + 1);
                    out.values.extend(sub.values);
                    out.has_unknown |= sub.has_unknown;
                } else {
                    out.has_unknown = true;
                }
            }
            if pol != QuickGuardPolarity::Negative
                && let Some((_, else_expr)) = &eif.else_branch
            {
                let sub = collect_non_quick_i64_values(else_expr, env, quick_vars, depth + 1);
                out.values.extend(sub.values);
                out.has_unknown |= sub.has_unknown;
            }
            out
        }
        Expr::Match(em) => {
            let pol = classify_quick_guard(&em.expr, quick_vars, 0);
            let mut out = SampleSizeOutcomes::default();
            for arm in &em.arms {
                if !arm_is_quick_only(&arm.pat, pol) {
                    let sub = collect_non_quick_i64_values(&arm.body, env, quick_vars, depth + 1);
                    out.values.extend(sub.values);
                    out.has_unknown |= sub.has_unknown;
                }
            }
            out
        }
        _ => SampleSizeOutcomes {
            values: Vec::new(),
            has_unknown: true,
        },
    }
}

fn path_tail_ident(path: &syn::Path) -> Option<String> {
    path.segments.last().map(|seg| seg.ident.to_string())
}

fn path_segments_str(path: &syn::Path) -> Vec<String> {
    path.segments
        .iter()
        .map(|seg| seg.ident.to_string())
        .collect()
}

struct TimedClosureVisitor<'a> {
    path: &'a str,
    masked_lines: &'a [String],
    used_lines: &'a mut HashSet<(String, usize)>,
    findings: &'a mut Vec<RustBenchLintFinding>,
    black_box_shadowed: bool,
    has_black_box: bool,
}

impl<'a> TimedClosureVisitor<'a> {
    fn emit(&mut self, rule_id: &str, anchor: &str, message: impl Into<String>) {
        let line = find_anchor_line(self.masked_lines, anchor, self.used_lines);
        self.findings.push(RustBenchLintFinding {
            rule_id: rule_id.to_string(),
            language: "rust".to_string(),
            path: self.path.to_string(),
            line,
            message: message.into(),
        });
    }
}

impl<'ast> Visit<'ast> for TimedClosureVisitor<'_> {
    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Expr::Path(p) = &*node.func {
            let segs = path_segments_str(&p.path);
            let tail = segs.last().map(String::as_str).unwrap_or("");
            if tail == "black_box" {
                let is_qualified_real = segs.len() >= 2
                    && matches!(
                        segs[segs.len() - 2].as_str(),
                        "criterion" | "hint" | "core" | "std"
                    );
                if !self.black_box_shadowed || is_qualified_real {
                    self.has_black_box = true;
                }
            } else if tail == "remove_dir_all" {
                self.emit(
                    "RUST_FS_DELETE_IN_ITER",
                    "remove_dir_all",
                    "`remove_dir_all` inside Criterion timed measurement closure.",
                );
            } else if tail == "bench_hash" {
                self.emit(
                    "RUST_HASH_IN_ITER",
                    "bench_hash",
                    "`bench_hash()` inside Criterion timed measurement closure.",
                );
            } else if tail == "drop" {
                self.emit(
                    "RUST_DROP_IN_ITER",
                    "drop(",
                    "`drop(...)` discards values inside Criterion timed measurement closure; consume via `black_box(...)`.",
                );
            } else if segs.len() >= 2 {
                let owner = segs[segs.len() - 2].as_str();
                if (owner == "Vec" && tail == "with_capacity")
                    || (owner == "String" && matches!(tail, "from" | "with_capacity"))
                {
                    let anchor = format!("{owner}::{tail}");
                    self.emit(
                        "RUST_ALLOC_IN_ITER",
                        &anchor,
                        format!("`{anchor}()` heap allocation inside Criterion timed measurement closure."),
                    );
                }
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let m = node.method.to_string();
        match m.as_str() {
            "clone" => self.emit(
                "RUST_CLONE_IN_ITER",
                ".clone(",
                "`.clone()` inside Criterion timed measurement closure.",
            ),
            "to_string" => self.emit(
                "RUST_ALLOC_IN_ITER",
                ".to_string(",
                "`.to_string()` heap allocation inside Criterion timed measurement closure.",
            ),
            "to_owned" => self.emit(
                "RUST_ALLOC_IN_ITER",
                ".to_owned(",
                "`.to_owned()` heap allocation inside Criterion timed measurement closure.",
            ),
            "ok" if node.args.is_empty() => self.emit(
                "RUST_OK_DISCARD_IN_ITER",
                ".ok(",
                "`.ok()` inside Criterion timed measurement closure discards fallible Result errors.",
            ),
            _ => {}
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_macro(&mut self, node: &'ast ExprMacro) {
        if let Some(tail) = path_tail_ident(&node.mac.path) {
            if tail == "vec" {
                self.emit(
                    "RUST_VEC_MACRO_IN_ITER",
                    "vec!",
                    "`vec![]` allocation inside Criterion timed measurement closure.",
                );
            } else if tail == "format" {
                self.emit(
                    "RUST_FORMAT_MACRO_IN_ITER",
                    "format!",
                    "`format!()` allocation inside Criterion timed measurement closure.",
                );
            }
        }
        visit::visit_expr_macro(self, node);
    }

    fn visit_stmt_macro(&mut self, node: &'ast syn::StmtMacro) {
        if let Some(tail) = path_tail_ident(&node.mac.path) {
            if tail == "vec" {
                self.emit(
                    "RUST_VEC_MACRO_IN_ITER",
                    "vec!",
                    "`vec![]` allocation inside Criterion timed measurement closure.",
                );
            } else if tail == "format" {
                self.emit(
                    "RUST_FORMAT_MACRO_IN_ITER",
                    "format!",
                    "`format!()` allocation inside Criterion timed measurement closure.",
                );
            }
        }
        visit::visit_stmt_macro(self, node);
    }
}

struct RustBenchVisitor<'a> {
    path: &'a str,
    masked_lines: &'a [String],
    used_lines: HashSet<(String, usize)>,
    consts: HashMap<String, i64>,
    quick_vars: HashSet<String>,
    in_quick_guard: usize,
    black_box_shadowed: bool,
    findings: Vec<RustBenchLintFinding>,
}

impl<'a> RustBenchVisitor<'a> {
    fn emit(&mut self, rule_id: &str, anchor: &str, message: impl Into<String>) {
        let line = find_anchor_line(self.masked_lines, anchor, &mut self.used_lines);
        self.findings.push(RustBenchLintFinding {
            rule_id: rule_id.to_string(),
            language: "rust".to_string(),
            path: self.path.to_string(),
            line,
            message: message.into(),
        });
    }

    fn collect_consts_from_items(&mut self, items: &[Item]) {
        for item in items {
            match item {
                Item::Const(c) => {
                    if let Some(v) = eval_const_i64(&c.expr, &self.consts, 0) {
                        self.consts.insert(c.ident.to_string(), v);
                    }
                }
                Item::Static(s) => {
                    if let Some(v) = eval_const_i64(&s.expr, &self.consts, 0) {
                        self.consts.insert(s.ident.to_string(), v);
                    }
                }
                Item::Mod(m) => {
                    if let Some((_, inner)) = &m.content {
                        self.collect_consts_from_items(inner);
                    }
                }
                _ => {}
            }
        }
    }

    fn collect_top_level_consts(&mut self, file: &syn::File) {
        // Two passes so forward-referenced constants resolve cleanly.
        for _ in 0..2 {
            self.collect_consts_from_items(&file.items);
        }
    }

    fn scan_shadowed_black_box(&mut self, file: &syn::File) {
        fn is_canonical_black_box_import(prefix: &[String], orig: &str) -> bool {
            if orig != "black_box" {
                return false;
            }
            matches!(
                prefix
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .as_slice(),
                ["criterion"] | ["std", "hint"] | ["core", "hint"]
            )
        }
        fn check_use_tree(tree: &syn::UseTree, prefix: &mut Vec<String>, shadowed: &mut bool) {
            match tree {
                syn::UseTree::Path(up) => {
                    prefix.push(up.ident.to_string());
                    check_use_tree(&up.tree, prefix, shadowed);
                    prefix.pop();
                }
                syn::UseTree::Name(un) => {
                    if un.ident == "black_box"
                        && !is_canonical_black_box_import(prefix, "black_box")
                    {
                        *shadowed = true;
                    }
                }
                syn::UseTree::Rename(ur) => {
                    if ur.rename == "black_box"
                        && !is_canonical_black_box_import(prefix, &ur.ident.to_string())
                    {
                        *shadowed = true;
                    }
                }
                syn::UseTree::Group(ug) => {
                    for item in &ug.items {
                        check_use_tree(item, prefix, shadowed);
                    }
                }
                syn::UseTree::Glob(_) => {}
            }
        }
        struct ShadowScanner {
            shadowed: bool,
        }
        impl<'ast> Visit<'ast> for ShadowScanner {
            fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
                if node.sig.ident == "black_box" {
                    self.shadowed = true;
                }
                visit::visit_item_fn(self, node);
            }
            fn visit_item_macro(&mut self, node: &'ast syn::ItemMacro) {
                if let Some(ident) = &node.ident
                    && ident == "black_box"
                {
                    self.shadowed = true;
                }
                visit::visit_item_macro(self, node);
            }
            fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
                if node.ident == "black_box" {
                    self.shadowed = true;
                }
                visit::visit_item_const(self, node);
            }
            fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
                if node.ident == "black_box" {
                    self.shadowed = true;
                }
                visit::visit_item_static(self, node);
            }
            fn visit_pat_ident(&mut self, node: &'ast syn::PatIdent) {
                if node.ident == "black_box" {
                    self.shadowed = true;
                }
                visit::visit_pat_ident(self, node);
            }
            fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
                let mut prefix = Vec::new();
                check_use_tree(&node.tree, &mut prefix, &mut self.shadowed);
                visit::visit_item_use(self, node);
            }
        }
        let mut scanner = ShadowScanner { shadowed: false };
        scanner.visit_file(file);
        if scanner.shadowed {
            self.black_box_shadowed = true;
            self.emit(
                "RUST_SHADOWED_BLACK_BOX",
                "black_box",
                "Local definition, binding, or non-canonical import shadows `criterion::black_box` / `std::hint::black_box`.",
            );
        }
    }
}

impl<'ast> Visit<'ast> for RustBenchVisitor<'_> {
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        let saved_consts = self.consts.clone();
        let saved_quick = self.quick_vars.clone();
        visit::visit_item_fn(self, node);
        self.consts = saved_consts;
        self.quick_vars = saved_quick;
    }

    fn visit_item_const(&mut self, node: &'ast syn::ItemConst) {
        if let Some(v) = eval_const_i64(&node.expr, &self.consts, 0) {
            self.consts.insert(node.ident.to_string(), v);
        }
        visit::visit_item_const(self, node);
    }

    fn visit_block(&mut self, node: &'ast syn::Block) {
        let saved_consts = self.consts.clone();
        let saved_quick = self.quick_vars.clone();
        visit::visit_block(self, node);
        self.consts = saved_consts;
        self.quick_vars = saved_quick;
    }

    fn visit_local(&mut self, node: &'ast Local) {
        fn collect_pat_idents(pat: &Pat, out: &mut Vec<String>) {
            match pat {
                Pat::Ident(pi) => out.push(pi.ident.to_string()),
                Pat::Type(pt) => collect_pat_idents(&pt.pat, out),
                Pat::Reference(pr) => collect_pat_idents(&pr.pat, out),
                Pat::Tuple(pt) => {
                    for elem in &pt.elems {
                        collect_pat_idents(elem, out);
                    }
                }
                Pat::Struct(ps) => {
                    for field in &ps.fields {
                        collect_pat_idents(&field.pat, out);
                    }
                }
                Pat::TupleStruct(pts) => {
                    for elem in &pts.elems {
                        collect_pat_idents(elem, out);
                    }
                }
                Pat::Slice(ps) => {
                    for elem in &ps.elems {
                        collect_pat_idents(elem, out);
                    }
                }
                Pat::Or(po) => {
                    for case in &po.cases {
                        collect_pat_idents(case, out);
                    }
                }
                _ => {}
            }
        }

        if matches!(node.pat, Pat::Wild(_)) {
            self.emit(
                "RUST_DISCARDED_RESULT",
                "let _",
                "Benchmark uses `let _ =` discarding a fallible Result or value; handle or check explicitly.",
            );
        } else {
            let mut bound_idents = Vec::new();
            collect_pat_idents(&node.pat, &mut bound_idents);

            let evaluated = node.init.as_ref().map(|init| {
                (
                    collect_non_quick_i64_values(&init.expr, &self.consts, &self.quick_vars, 0),
                    classify_quick_guard(&init.expr, &self.quick_vars, 0),
                )
            });

            // Clear any shadowed bindings before applying the new initializer's facts.
            for ident in &bound_idents {
                self.consts.remove(ident);
                self.quick_vars.remove(ident);
            }

            if bound_idents.len() == 1
                && let Some((outcomes, pol)) = evaluated
            {
                let ident = bound_idents.into_iter().next().unwrap_or_default();
                if let Some(&min_val) = outcomes.values.iter().min() {
                    self.consts.insert(ident.clone(), min_val);
                }
                if pol == QuickGuardPolarity::Positive {
                    self.quick_vars.insert(ident);
                }
            }
        }
        visit::visit_local(self, node);
    }

    fn visit_stmt(&mut self, node: &'ast Stmt) {
        if let Stmt::Expr(Expr::MethodCall(mc), Some(_semi)) = node
            && mc.method == "ok"
            && mc.args.is_empty()
        {
            self.emit(
                "RUST_DISCARDED_RESULT",
                ".ok()",
                "Benchmark discards a fallible Result via statement `.ok();`; handle or check explicitly.",
            );
        }
        visit::visit_stmt(self, node);
    }

    fn visit_expr_if(&mut self, node: &'ast ExprIf) {
        self.visit_expr(&node.cond);
        let pol = classify_quick_guard(&node.cond, &self.quick_vars, 0);
        if pol == QuickGuardPolarity::Positive {
            self.in_quick_guard += 1;
        }
        self.visit_block(&node.then_branch);
        if pol == QuickGuardPolarity::Positive {
            self.in_quick_guard = self.in_quick_guard.saturating_sub(1);
        }
        if let Some((_, else_expr)) = &node.else_branch {
            if pol == QuickGuardPolarity::Negative {
                self.in_quick_guard += 1;
            }
            self.visit_expr(else_expr);
            if pol == QuickGuardPolarity::Negative {
                self.in_quick_guard = self.in_quick_guard.saturating_sub(1);
            }
        }
    }

    fn visit_expr_match(&mut self, node: &'ast ExprMatch) {
        self.visit_expr(&node.expr);
        let pol = classify_quick_guard(&node.expr, &self.quick_vars, 0);
        for arm in &node.arms {
            let quick_arm = arm_is_quick_only(&arm.pat, pol);
            if quick_arm {
                self.in_quick_guard += 1;
            }
            self.visit_arm(arm);
            if quick_arm {
                self.in_quick_guard = self.in_quick_guard.saturating_sub(1);
            }
        }
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let method = node.method.to_string();
        if method == "sample_size"
            && self.in_quick_guard == 0
            && let Some(arg) = node.args.first()
        {
            let outcomes = collect_non_quick_i64_values(arg, &self.consts, &self.quick_vars, 0);
            if let Some(&min_bad) = outcomes.values.iter().filter(|&&v| v < 100).min() {
                self.emit(
                    "RUST_SMALL_SAMPLE_SIZE",
                    "sample_size",
                    format!(
                        "Criterion sample_size({min_bad}) < 100 is rejected outside an AST AEGIS_BENCH_QUICK guard."
                    ),
                );
            } else if outcomes.has_unknown || outcomes.values.is_empty() {
                self.emit(
                    "RUST_UNPROVEN_SAMPLE_SIZE",
                    "sample_size",
                    "Criterion sample_size(...) outside an AEGIS_BENCH_QUICK guard must be statically provable >= 100 (fail-closed).",
                );
            }
        }

        let routine_arg: Option<&Expr> = match method.as_str() {
            "iter" | "iter_custom" | "iter_with_large_drop" if !node.args.is_empty() => {
                node.args.first()
            }
            "iter_batched" | "iter_batched_ref" | "iter_with_setup" if node.args.len() >= 2 => {
                node.args.iter().nth(1)
            }
            _ => None,
        };

        if let Some(routine) = routine_arg {
            // Visit receiver & setup args normally (not as timed routine).
            self.visit_expr(&node.receiver);
            if matches!(
                method.as_str(),
                "iter_batched" | "iter_batched_ref" | "iter_with_setup"
            ) && let Some(setup_arg) = node.args.first()
            {
                self.visit_expr(setup_arg);
            }
            let mut timed_visitor = TimedClosureVisitor {
                path: self.path,
                masked_lines: self.masked_lines,
                used_lines: &mut self.used_lines,
                findings: &mut self.findings,
                black_box_shadowed: self.black_box_shadowed,
                has_black_box: false,
            };
            timed_visitor.visit_expr(routine);
            if !timed_visitor.has_black_box {
                self.emit(
                    "RUST_MISSING_BLACK_BOX",
                    &format!(".{method}("),
                    format!("Criterion `{method}` measurement closure is missing `black_box(...)` barrier."),
                );
            }
            // Also check `let _ =` inside routine via normal visitor.
            self.visit_expr(routine);
            return;
        }

        visit::visit_expr_method_call(self, node);
    }
}

/// Parse and lint a Rust benchmark file using `syn 2.0` AST analysis.
pub fn lint_rust_bench_source_ast(source: &str, path: &str) -> Vec<RustBenchLintFinding> {
    let parsed = match syn::parse_file(source) {
        Ok(file) => file,
        Err(err) => {
            return vec![RustBenchLintFinding {
                rule_id: "RUST_SYNTAX_INVALID".to_string(),
                language: "rust".to_string(),
                path: path.to_string(),
                line: 1,
                message: format!("Rust benchmark source failed syn 2.0 parse (fail-closed): {err}"),
            }];
        }
    };
    let masked = mask_rust_comments_and_strings(source);
    let masked_lines: Vec<String> = masked.lines().map(ToString::to_string).collect();
    let mut visitor = RustBenchVisitor {
        path,
        masked_lines: &masked_lines,
        used_lines: HashSet::new(),
        consts: HashMap::new(),
        quick_vars: HashSet::new(),
        in_quick_guard: 0,
        black_box_shadowed: false,
        findings: Vec::new(),
    };
    visitor.collect_top_level_consts(&parsed);
    visitor.scan_shadowed_black_box(&parsed);
    visitor.visit_file(&parsed);
    visitor.findings
}

fn line_has_reviewed_equivalent_marker(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if let Some(pos) = lower.find("aese: equivalent_mutant(") {
        let rest = &line[pos + "aese: equivalent_mutant(".len()..];
        if let Some(end) = rest.find(')') {
            let inner = rest[..end].trim();
            if let Some(reason) = inner.strip_prefix("reason=") {
                return !reason
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'')
                    .is_empty();
            }
            return !inner.is_empty();
        }
    }
    false
}

/// Generate bounded, `syn 2.0`-verified delta-scoped Rust AST mutants strictly inside `changed_lines`.
pub fn generate_rust_delta_mutants_ast(
    source: &str,
    changed_lines: &[usize],
    max_mutants: usize,
) -> RustMutantGenerationResult {
    if let Err(err) = syn::parse_file(source) {
        return RustMutantGenerationResult {
            valid_ast: false,
            mutants: Vec::new(),
            equivalent_mutant_lines: Vec::new(),
            error: Some(format!("syn 2.0 parse failed: {err}")),
        };
    }

    let limit = max_mutants.clamp(1, 15);
    let raw_lines: Vec<&str> = source.lines().collect();
    let masked = mask_rust_comments_and_strings(source);
    let masked_lines: Vec<&str> = masked.lines().collect();

    let target_lines: Vec<usize> = if changed_lines.is_empty() {
        (1..=raw_lines.len()).collect()
    } else {
        let mut unique: Vec<usize> = changed_lines
            .iter()
            .copied()
            .filter(|&ln| ln >= 1 && ln <= raw_lines.len())
            .collect();
        unique.sort_unstable();
        unique.dedup();
        unique
    };

    let operators: &[(&str, &str, &str)] = &[
        ("EQ_TO_NE", "==", "!="),
        ("NE_TO_EQ", "!=", "=="),
        ("LE_TO_LT", "<=", "<"),
        ("GE_TO_GT", ">=", ">"),
        ("LT_TO_LE", " < ", " <= "),
        ("GT_TO_GE", " > ", " >= "),
        ("AND_TO_OR", "&&", "||"),
        ("OR_TO_AND", "||", "&&"),
        ("ADD_TO_SUB", " + ", " - "),
        ("SUB_TO_ADD", " - ", " + "),
        ("TRUE_TO_FALSE", "true", "false"),
        ("FALSE_TO_TRUE", "false", "true"),
    ];

    let mut mutants = Vec::new();
    let mut equivalent_lines = Vec::new();
    let mut seen_sources = HashSet::new();

    for line_no in target_lines {
        if mutants.len() >= limit {
            break;
        }
        let idx = line_no - 1;
        let orig_line = raw_lines[idx];
        let masked_line = masked_lines.get(idx).copied().unwrap_or("");
        if line_has_reviewed_equivalent_marker(orig_line) {
            equivalent_lines.push(line_no);
            continue;
        }
        let trimmed = masked_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("use ")
            || trimmed.starts_with("#[")
            || trimmed.starts_with("pub mod ")
            || trimmed.starts_with("mod ")
        {
            continue;
        }

        for &(op_name, from_tok, to_tok) in operators {
            if mutants.len() >= limit {
                break;
            }
            let Some(col) = masked_line.find(from_tok) else {
                continue;
            };
            // Guard word boundaries for `true`/`false`.
            if from_tok == "true" || from_tok == "false" {
                let before_ok = col == 0
                    || !masked_line.as_bytes()[col - 1].is_ascii_alphanumeric()
                        && masked_line.as_bytes()[col - 1] != b'_';
                let after_idx = col + from_tok.len();
                let after_ok = after_idx >= masked_line.len()
                    || !masked_line.as_bytes()[after_idx].is_ascii_alphanumeric()
                        && masked_line.as_bytes()[after_idx] != b'_';
                if !(before_ok && after_ok) {
                    continue;
                }
            }
            let mut mutated_line = String::with_capacity(orig_line.len() + 4);
            mutated_line.push_str(&orig_line[..col]);
            mutated_line.push_str(to_tok);
            mutated_line.push_str(&orig_line[col + from_tok.len()..]);

            let mut candidate_lines = raw_lines.clone();
            candidate_lines[idx] = &mutated_line;
            let mut mutated_source = candidate_lines.join("\n");
            if source.ends_with('\n') {
                mutated_source.push('\n');
            }
            if !seen_sources.insert(mutated_source.clone()) {
                continue;
            }
            // Only emit mutants that parse cleanly through `syn 2.0`.
            if syn::parse_file(&mutated_source).is_ok() {
                mutants.push(RustDeltaMutant {
                    mutant_id: format!("rust-mut-{line_no}-{op_name}"),
                    operator: op_name.to_string(),
                    line: line_no,
                    original_line: orig_line.to_string(),
                    mutated_line,
                    mutated_source,
                });
            }
        }
    }

    RustMutantGenerationResult {
        valid_ast: true,
        mutants,
        equivalent_mutant_lines: equivalent_lines,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syn_linter_catches_const_sample_size_comment_bypass_discard_and_allocs() {
        let bypass_src = r#"
            const N: usize = 10;
            fn bench_bypass(c: &mut Criterion) {
                let mut group = c.benchmark_group("bypass");
                // AEGIS_BENCH_QUICK
                group.sample_size(N);
                let local_n = 5 * 2;
                group.sample_size(local_n);
                group.bench_function("sneaky", |b| {
                    b.iter(|| {
                        let mut v = Vec::with_capacity(64);
                        let s = "hello".to_string();
                        v.push(s.len());
                        let out = fallible().ok();
                        drop(out);
                        black_box(v.len())
                    })
                });
                fallible().ok();
            }
        "#;
        let findings = lint_rust_bench_source_ast(bypass_src, "benches/bypass.rs");
        let rules: HashSet<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(rules.contains("RUST_SMALL_SAMPLE_SIZE"), "rules={rules:?}");
        assert!(rules.contains("RUST_ALLOC_IN_ITER"), "rules={rules:?}");
        assert!(rules.contains("RUST_OK_DISCARD_IN_ITER"), "rules={rules:?}");
        assert!(rules.contains("RUST_DROP_IN_ITER"), "rules={rules:?}");
        assert!(rules.contains("RUST_DISCARDED_RESULT"), "rules={rules:?}");

        // Two small sample_size calls (const N and local_n) must both be flagged despite comment!
        let small_count = findings
            .iter()
            .filter(|f| f.rule_id == "RUST_SMALL_SAMPLE_SIZE")
            .count();
        assert_eq!(small_count, 2);
    }

    #[test]
    fn syn_linter_accepts_real_quick_guard_and_clean_batched_bench() {
        let clean_src = r#"
            const SAMPLE_SIZE: usize = 200;
            fn bench_clean(c: &mut Criterion) {
                let mut group = c.benchmark_group("clean");
                if std::env::var("AEGIS_BENCH_QUICK").is_ok() {
                    group.sample_size(10);
                } else {
                    group.sample_size(SAMPLE_SIZE);
                }
                let sealer = make_sealer();
                group.bench_function("good", |b| {
                    b.iter_batched(
                        || (Vec::with_capacity(64), "seed".to_string()),
                        |(mut buf, label)| {
                            buf.push(label.len());
                            black_box(buf.len())
                        },
                        BatchSize::SmallInput,
                    )
                });
                drop(sealer);
            }
        "#;
        let findings = lint_rust_bench_source_ast(clean_src, "benches/clean.rs");
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }

    #[test]
    fn syn_linter_fails_closed_on_syntax_error() {
        let bad = "fn broken( { group.sample_size(10); ";
        let findings = lint_rust_bench_source_ast(bad, "benches/broken.rs");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "RUST_SYNTAX_INVALID");
    }

    #[test]
    fn syn_mutator_generates_valid_delta_mutants_and_honors_equivalent_marker() {
        let src = "\
pub fn threshold_ok(x: i64, limit: i64) -> bool {
    let adjusted = x + 1;
    let eq_guard = x >= 0; // aese: equivalent_mutant(reason=non-negative precondition)
    if adjusted >= limit && eq_guard {
        true
    } else {
        false
    }
}
";
        let res = generate_rust_delta_mutants_ast(src, &[2, 3, 4, 5], 10);
        assert!(res.valid_ast);
        assert_eq!(res.equivalent_mutant_lines, vec![3]);
        assert!(!res.mutants.is_empty());
        assert!(res.mutants.iter().all(|m| m.line != 3));
        assert!(
            res.mutants
                .iter()
                .all(|m| syn::parse_file(&m.mutated_source).is_ok())
        );
    }

    #[test]
    fn syn_linter_catches_if_expr_negated_quick_match_err_and_shadowed_black_box() {
        let sneaky_if = r#"
            fn black_box<T>(x: T) -> T { x }
            fn bench_evade(c: &mut Criterion) {
                let mut g = c.benchmark_group("evade");
                g.sample_size(if true { 10 } else { 100 });
                let q = std::env::var("AEGIS_BENCH_QUICK").is_ok();
                g.sample_size(if q { 10 } else { 10 });
                if std::env::var("AEGIS_BENCH_QUICK").is_err() {
                    g.sample_size(10);
                }
                match std::env::var("AEGIS_BENCH_QUICK") {
                    Ok(_) => { g.sample_size(10); }
                    Err(_) => { g.sample_size(10); }
                }
                g.bench_function("shadow", |b| {
                    b.iter(|| black_box(1 + 1))
                });
                g.bench_function("large_drop", |b| {
                    b.iter_with_large_drop(|| Vec::<u8>::with_capacity(16))
                });
            }
        "#;
        let findings = lint_rust_bench_source_ast(sneaky_if, "benches/evade.rs");
        let rules: HashSet<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert!(rules.contains("RUST_SMALL_SAMPLE_SIZE"), "rules={rules:?}");
        assert!(rules.contains("RUST_SHADOWED_BLACK_BOX"), "rules={rules:?}");
        assert!(rules.contains("RUST_MISSING_BLACK_BOX"), "rules={rules:?}");
        assert!(rules.contains("RUST_ALLOC_IN_ITER"), "rules={rules:?}");

        // Four non-quick small sample_size paths: `if true`, `else { 10 }`, `is_err()`, and `Err(_)` arm.
        let small_count = findings
            .iter()
            .filter(|f| f.rule_id == "RUST_SMALL_SAMPLE_SIZE")
            .count();
        assert_eq!(small_count, 4, "findings={findings:?}");
    }

    #[test]
    fn syn_linter_blocks_sec_l0_005_all_four_ast_bypasses() {
        // Bypass 1: inverted `== Err(VarError::NotPresent)` polarity
        let b1 = r#"
            fn bench_b1(c: &mut Criterion) {
                let mut g = c.benchmark_group("b1");
                if std::env::var("AEGIS_BENCH_QUICK") == Err(std::env::VarError::NotPresent) {
                    g.sample_size(10);
                }
                g.bench_function("f", |b| b.iter(|| std::hint::black_box(1 + 1)));
            }
        "#;
        let f1 = lint_rust_bench_source_ast(b1, "benches/b1.rs");
        assert!(
            f1.iter().any(|f| f.rule_id == "RUST_SMALL_SAMPLE_SIZE"),
            "inverted == Err must be flagged: {f1:?}"
        );

        // Bypass 2: tautological `matches!(..., Ok(_) | _)`
        let b2 = r#"
            fn bench_b2(c: &mut Criterion) {
                let mut g = c.benchmark_group("b2");
                if matches!(std::env::var("AEGIS_BENCH_QUICK"), Ok(_) | _) {
                    g.sample_size(10);
                }
                g.bench_function("f", |b| b.iter(|| std::hint::black_box(1 + 1)));
            }
        "#;
        let f2 = lint_rust_bench_source_ast(b2, "benches/b2.rs");
        assert!(
            f2.iter().any(|f| f.rule_id == "RUST_SMALL_SAMPLE_SIZE"),
            "tautological matches! must be flagged: {f2:?}"
        );

        // Bypass 3: non-literal const conversion `usize::from(10u8)` AND opaque dynamic `get_n()`
        let b3 = r#"
            fn bench_b3(c: &mut Criterion) {
                let mut g = c.benchmark_group("b3");
                g.sample_size(usize::from(10u8));
                g.sample_size(get_dynamic_n());
                g.bench_function("f", |b| b.iter(|| std::hint::black_box(1 + 1)));
            }
        "#;
        let f3 = lint_rust_bench_source_ast(b3, "benches/b3.rs");
        assert!(
            f3.iter().any(|f| f.rule_id == "RUST_SMALL_SAMPLE_SIZE"),
            "usize::from(10u8) must be caught: {f3:?}"
        );
        assert!(
            f3.iter().any(|f| f.rule_id == "RUST_UNPROVEN_SAMPLE_SIZE"),
            "opaque dynamic sample_size must fail closed: {f3:?}"
        );

        // Bypass 4: `let black_box = |x| x;` closure shadowing AND `use noop as black_box;`
        let b4a = r#"
            fn bench_b4a(c: &mut Criterion) {
                let black_box = |x: i32| x;
                c.bench_function("f", |b| b.iter(|| black_box(1 + 1)));
            }
        "#;
        let f4a = lint_rust_bench_source_ast(b4a, "benches/b4a.rs");
        assert!(
            f4a.iter().any(|f| f.rule_id == "RUST_SHADOWED_BLACK_BOX"),
            "closure black_box shadow must be flagged: {f4a:?}"
        );
        let b4b = r#"
            use crate::noop as black_box;
            fn bench_b4b(c: &mut Criterion) {
                c.bench_function("f", |b| b.iter(|| black_box(1 + 1)));
            }
        "#;
        let f4b = lint_rust_bench_source_ast(b4b, "benches/b4b.rs");
        assert!(
            f4b.iter().any(|f| f.rule_id == "RUST_SHADOWED_BLACK_BOX"),
            "aliased use black_box shadow must be flagged: {f4b:?}"
        );
    }

    #[test]
    fn syn_linter_catches_shadowed_quick_var_and_const_bypass() {
        let src = r#"
            fn bench_shadow_bypass(c: &mut Criterion) {
                let mut g = c.benchmark_group("s");
                let q = std::env::var("AEGIS_BENCH_QUICK").is_ok();
                let q = true;
                if q { g.sample_size(10); }
                let n = 200;
                let n = std::hint::black_box(10);
                g.sample_size(n);
                g.bench_function("f", |b| b.iter(|| std::hint::black_box(1)));
            }
        "#;
        let rules: HashSet<_> = lint_rust_bench_source_ast(src, "benches/s.rs")
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        assert!(rules.contains("RUST_SMALL_SAMPLE_SIZE"));
        assert!(rules.contains("RUST_UNPROVEN_SAMPLE_SIZE"));
    }
}
