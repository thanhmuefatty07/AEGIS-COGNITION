use aegis_graph_core::GraphEngine;
use aegis_graph_core::frontend::scip::{
    ScipDocument, ScipIndex, ScipOccurrence, ScipRelationship, ScipSymbolInfo, decode_scip_index,
    encode_scip_index,
};
use aegis_graph_core::model::{Provenance, RelKind, SymKind};
use aegis_graph_core::protocol::{estimate_tokens, parse_sym_handle};
use aegis_graph_core::security::{ContainmentError, read_contained_file};
use aegis_graph_core::store::mmap_csr::{CsrError, MmapCsr};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

fn write_file(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(p, body).unwrap();
}

fn build_polyglot_fixture(root: &Path) {
    write_file(root, ".gitignore", "ignored_secret.py\nbuild_out/\n");
    write_file(
        root,
        "ignored_secret.py",
        "def secret_fn():\n    return 42\n",
    );
    write_file(root, "build_out/gen.py", "def generated():\n    pass\n");

    // Rust with lifetimes `'a` / `'static`, PyO3 export, Tauri cmd, unsafe, and `append` method (must NOT cross-link with Python!)
    write_file(
        root,
        "backend/src/lib.rs",
        r#"
use std::collections::HashMap;

pub struct Registry<'a> {
    pub label: &'a str,
}

impl<'a> Registry<'a> {
    pub fn with_label(label: &'a str) -> Self {
        Self { label }
    }

    pub fn append(&mut self, item: &'static str) -> usize {
        item.len()
    }
}

#[pyfunction]
pub fn native_verify_token<'a>(token: &'a str) -> bool {
    let _r = Registry::with_label(token);
    unsafe { !token.is_empty() }
}

#[tauri::command]
pub fn fetch_metrics(scope: String) -> String {
    format!("ok:{scope}")
}

#[test]
fn test_registry_lifetime() {
    assert!(native_verify_token("abc"));
}
"#,
    );

    // Python module with class methods, PyO3 seam call, SQL query, and `list.append`
    write_file(
        root,
        "py/auth_service.py",
        r#"
import sqlite3
from typing import List

class TokenValidator:
    def validate(self, token: str) -> bool:
        items: List[str] = []
        items.append(token)
        return native_verify_token(token)

    def fetch_sessions(self, conn: sqlite3.Connection) -> list:
        return conn.execute("SELECT id FROM sessions WHERE active = 1").fetchall()
"#,
    );

    write_file(
        root,
        "py/test_auth_service.py",
        r#"
from py.auth_service import TokenValidator

def test_token_validator_calls_rust_seam():
    validator = TokenValidator()
    assert validator.validate("abc") is True
"#,
    );

    // TypeScript / TSX calling Tauri invoke + HTTP route + local consts inside body
    write_file(
        root,
        "frontend/Panel.tsx",
        r#"
import { invoke } from "@tauri-apps/api/core";

export function MetricsPanel() {
    const localStateCounter = 1;
    const localHelper = localStateCounter + 1;
    return invoke("fetch_metrics", { scope: "prod" });
}

export async function loadItems() {
    const localResp = await fetch("/api/v1/items");
    return localResp;
}
"#,
    );

    // Python FastAPI HTTP route matching `/api/v1/items`
    write_file(
        root,
        "api/routes.py",
        r#"
@app.get("/api/v1/items")
def list_items():
    return {"items": []}
"#,
    );

    // SQL DDL matching `sessions`
    write_file(
        root,
        "schema/init.sql",
        "CREATE TABLE IF NOT EXISTS sessions (id INTEGER PRIMARY KEY, active INTEGER);\n",
    );

    // Go + Protobuf
    write_file(
        root,
        "go/worker.go",
        r#"
package worker

type Worker struct {
    id int
}

func (w *Worker) RunTask() int {
    return w.id
}

func TestWorkerRun() {
    w := Worker{id: 1}
    _ = w.RunTask()
}
"#,
    );

    write_file(
        root,
        "proto/sync.proto",
        "service SyncService {\n  rpc PushDelta (DeltaReq) returns (DeltaResp);\n}\n",
    );
}

#[test]
fn external_non_aegis_polyglot_repo_comprehension_seams_and_tests() {
    let dir = tempfile::tempdir().unwrap();
    build_polyglot_fixture(dir.path());

    let engine = GraphEngine::build(dir.path(), true).unwrap();
    let snap = engine.snapshot();
    let status = engine.status();

    assert!(status.file_count >= 8);
    // `.gitignore` must exclude secret/generated files
    assert!(
        snap.live_files()
            .iter()
            .all(|f| !f.rel_path.contains("ignored_secret") && !f.rel_path.contains("build_out"))
    );

    // Rust lifetime functions must all be extracted (0 lost!)
    let verify_ids = snap.lookup_ident("native_verify_token");
    assert_eq!(verify_ids.len(), 1);
    let verify_sym = snap.sym(verify_ids[0]).unwrap();
    assert_eq!(verify_sym.kind, SymKind::Fn);
    assert!(verify_sym.start_line < verify_sym.end_line);

    // Surface signals `@surf:*` must include pyo3_ffi and unsafe_block on `native_verify_token`
    let tags = engine.surface_tags_for(verify_ids[0]);
    assert!(tags.iter().any(|t| t == "@surf:pyo3_ffi"));
    assert!(tags.iter().any(|t| t == "@surf:unsafe_block"));

    // Python class methods (`has_method`) extracted
    let validate_ids = snap.lookup_ident("validate");
    assert_eq!(validate_ids.len(), 1);
    let val_sym = snap.sym(validate_ids[0]).unwrap();
    assert_eq!(val_sym.kind, SymKind::Method);
    assert!(val_sym.parent_sym_id.is_some());

    // TS local variables inside function body must NOT flood symbol table
    assert!(snap.lookup_ident("localStateCounter").is_empty());
    assert!(snap.lookup_ident("localHelper").is_empty());
    assert!(snap.lookup_ident("localResp").is_empty());

    // Zero cross-language `append` pollution (Python `items.append` must NOT link to Rust `Registry::append`)
    let rust_append_id = snap.lookup_ident("append")[0];
    let rust_append_callers = snap.rev_edges(rust_append_id);
    assert!(
        rust_append_callers
            .iter()
            .all(|(src, _)| snap.sym(*src).unwrap().lang == aegis_graph_core::model::Lang::Rust)
    );

    // Cross-language seams: PyO3, Tauri IPC, HTTP, SQL must all exist
    let has_rel = |sid: u32, kind: RelKind| -> bool {
        snap.fwd_edges(sid)
            .iter()
            .chain(snap.rev_edges(sid).iter())
            .any(|(_, m)| m.rel_kind() == kind)
    };
    assert!(has_rel(verify_ids[0], RelKind::Pyo3Seam));
    let fetch_metrics_id = snap.lookup_ident("fetch_metrics")[0];
    assert!(has_rel(fetch_metrics_id, RelKind::TauriIpcSeam));
    let list_items_id = snap.lookup_ident("list_items")[0];
    assert!(has_rel(list_items_id, RelKind::HttpSeam));
    let sessions_tbl_id = snap.lookup_ident("sessions")[0];
    assert!(has_rel(sessions_tbl_id, RelKind::SqlSeam));

    // Static TESTED_BY edge from `validate` to `test_token_validator_calls_rust_seam`
    assert!(
        snap.fwd_edges(validate_ids[0])
            .iter()
            .any(|(_, m)| m.rel_kind() == RelKind::TestedBy)
    );

    // Persisted `.aegis/graph.csr` reopens cleanly with matching Merkle root and fails closed on corruption
    let reopened = GraphEngine::open_or_build(dir.path()).unwrap();
    assert_eq!(reopened.status().merkle_root, status.merkle_root);

    let csr_path = dir.path().join(".aegis/graph.1.csr");
    let mut raw = fs::read(&csr_path).unwrap();
    raw[20] ^= 0xFF;
    let bad_path = dir.path().join(".aegis/corrupt.csr");
    fs::write(&bad_path, raw).unwrap();
    assert!(matches!(
        MmapCsr::open_mmap(&bad_path),
        Err(CsrError::ChecksumMismatch)
    ));
}

#[test]
fn incremental_delta_and_watcher_preserve_clean_files_and_invalidate_reflect() {
    let dir = tempfile::tempdir().unwrap();
    build_polyglot_fixture(dir.path());
    for i in 0..20 {
        write_file(
            dir.path(),
            &format!("py/mod_{i:02}.py"),
            &format!("def helper_{i}(x: int) -> int:\n    return x + {i}\n"),
        );
    }

    let engine = GraphEngine::build(dir.path(), true).unwrap();
    let validate_id = engine.snapshot().lookup_ident("validate")[0];
    engine.record_reflect(validate_id, true, 1_700_000_000_000);
    let v1 = engine.record_reflect(validate_id, true, 1_700_000_001_000);
    assert_eq!(
        v1.disposition,
        aegis_graph_core::store::bitemporal::ReflectDisposition::Corroborated
    );

    // Unchanged hash short-circuit
    let noop_stats = engine.apply_dirty_paths(&["py/auth_service.py"]).unwrap();
    assert_eq!(noop_stats.files_unchanged_short_circuit, 1);
    assert_eq!(noop_stats.files_reparsed, 0);

    // Modify one file and measure incremental delta time
    write_file(
        dir.path(),
        "py/auth_service.py",
        r#"
import sqlite3
class TokenValidator:
    def validate(self, token: str, strict: bool = True) -> bool:
        return native_verify_token(token) and strict

    def new_helper(self) -> int:
        return 7
"#,
    );
    let t0 = Instant::now();
    let inc_stats = engine.apply_dirty_paths(&["py/auth_service.py"]).unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(inc_stats.files_reparsed, 1);
    assert!(
        elapsed < Duration::from_millis(100),
        "incremental single-file delta took too long: {elapsed:?}"
    );
    #[cfg(not(debug_assertions))]
    assert!(
        elapsed < Duration::from_millis(5),
        "release incremental single-file delta exceeded 5ms target: {elapsed:?}"
    );

    let snap2 = engine.snapshot();
    assert!(!snap2.lookup_ident("new_helper").is_empty());
    assert!(!snap2.is_sym_alive(validate_id));
    assert!(snap2.overlay.tombstone_ratio() > 0.0);
    let new_validate_id = snap2.lookup_ident("validate")[0];
    let stale_verdict = engine.reflect_verdict(new_validate_id, 1_700_000_002_000);
    assert_eq!(
        stale_verdict.disposition,
        aegis_graph_core::store::bitemporal::ReflectDisposition::StaleCodeFingerprint
    );

    // Compaction removes tombstones and keeps live symbols intact
    engine.compact(true).unwrap();
    let snap3 = engine.snapshot();
    assert_eq!(snap3.overlay.tombstoned_syms.count_ones(..), 0);
    assert!(!snap3.lookup_ident("new_helper").is_empty());

    // Live notify watcher detects write
    let mut watcher = engine.start_watcher().unwrap();
    let epoch_before = engine.status().epoch;
    write_file(
        dir.path(),
        "py/mod_00.py",
        "def helper_0(x: int) -> int:\n    return x + 999\n\ndef added_via_watch() -> int:\n    return 1\n",
    );
    let mut watched_hit = false;
    for _ in 0..40 {
        std::thread::sleep(Duration::from_millis(25));
        if engine.status().epoch > epoch_before
            && !engine.snapshot().lookup_ident("added_via_watch").is_empty()
        {
            watched_hit = true;
            break;
        }
    }
    watcher.stop();
    assert!(
        watched_hit,
        "notify watcher did not dispatch incremental delta"
    );
}

#[test]
fn scip_wire_parser_and_dynamic_coverage_and_l0_l1_l2_compression() {
    let dir = tempfile::tempdir().unwrap();
    build_polyglot_fixture(dir.path());
    let engine = GraphEngine::build(dir.path(), false).unwrap();

    // 1. Hand-written zero-protoc SCIP binary protobuf roundtrip & COMPILER_PROVEN edges
    let scip_index = ScipIndex {
        documents: vec![ScipDocument {
            relative_path: "py/auth_service.py".to_owned(),
            language: "python".to_owned(),
            occurrences: vec![
                ScipOccurrence {
                    range: vec![5, 8, 5, 16], // 0-based line 5 -> 1-based line 6 (`validate`)
                    symbol: "scip-python py auth_service TokenValidator#validate().".to_owned(),
                    symbol_roles: 1,
                },
                ScipOccurrence {
                    range: vec![10, 8, 10, 22], // 0-based line 10 -> 1-based line 11 (`fetch_sessions`)
                    symbol: "scip-python py auth_service TokenValidator#fetch_sessions()."
                        .to_owned(),
                    symbol_roles: 1,
                },
                ScipOccurrence {
                    range: vec![6, 10, 6, 20], // call inside validate referencing fetch_sessions
                    symbol: "scip-python py auth_service TokenValidator#fetch_sessions()."
                        .to_owned(),
                    symbol_roles: 0,
                },
            ],
            symbols: vec![ScipSymbolInfo {
                symbol: "scip-python py auth_service TokenValidator#validate().".to_owned(),
                documentation: vec!["Validates token".to_owned()],
                relationships: vec![ScipRelationship {
                    symbol: "scip-python py auth_service TokenValidator#fetch_sessions()."
                        .to_owned(),
                    is_reference: true,
                    is_implementation: false,
                    is_type_definition: false,
                    is_definition: false,
                }],
            }],
        }],
        external_symbols: vec![],
    };
    let wire = encode_scip_index(&scip_index);
    assert_eq!(decode_scip_index(&wire).unwrap(), scip_index);
    // Malformed truncated wire must fail closed
    assert!(decode_scip_index(&[0xFF, 0xFF, 0xFF]).is_err());

    let scip_report = engine.ingest_scip_bytes(&wire).unwrap();
    assert_eq!(scip_report.definitions_matched, 2);
    assert!(scip_report.compiler_proven_edges_added >= 1);
    let val_id = engine.snapshot().lookup_ident("validate")[0];
    assert!(
        engine
            .snapshot()
            .fwd_edges(val_id)
            .iter()
            .any(|(_, m)| m.provenance() == Provenance::CompilerProven)
    );

    // 2. Dynamic coverage ingestion (`coverage.py` JSON)
    let cov_json = serde_json::json!({
        "files": {
            "py/auth_service.py": {
                "executed_lines": [6, 7, 8, 9]
            }
        }
    });
    let cov_report = engine.ingest_coverage_bytes(cov_json.to_string().as_bytes());
    assert_eq!(cov_report.files_matched, 1);
    assert!(cov_report.symbols_covered >= 1);
    assert!(engine.status().dynamic_coverage_edges >= 1);

    // 3. Silent L0 skeleton token compression vs raw files
    let skeleton = engine.query_skeleton("validate native_verify_token sessions", 256, 1, true);
    assert!(skeleton.contains("@sym:"));
    assert!(skeleton.contains("@f"));
    assert!(skeleton.contains(":L"));
    assert!(!skeleton.contains("<html"));
    assert!(!skeleton.contains("mermaid"));
    assert!(estimate_tokens(&skeleton) <= 256);

    let raw_bytes: usize = [
        "backend/src/lib.rs",
        "py/auth_service.py",
        "py/test_auth_service.py",
        "frontend/Panel.tsx",
        "api/routes.py",
        "schema/init.sql",
        "go/worker.go",
        "proto/sync.proto",
    ]
    .iter()
    .map(|p| fs::read_to_string(dir.path().join(p)).unwrap().len())
    .sum();
    assert!(
        skeleton.len() * 2 < raw_bytes,
        "expected >2x compression: skeleton={}, raw={}",
        skeleton.len(),
        raw_bytes
    );

    // 4. L1 hash-verified hydration + fail-closed tamper check
    let first_handle = skeleton
        .lines()
        .nth(1)
        .and_then(|l| l.split_whitespace().next())
        .and_then(parse_sym_handle)
        .unwrap();
    let hydrated = engine.hydrate_handles(&[first_handle], 0, 8192).unwrap();
    assert_eq!(hydrated.len(), 1);
    assert!(!hydrated[0].text.is_empty());

    // Tamper file on disk without updating snapshot -> hydrate_handles MUST fail closed!
    let target_file = dir.path().join(&hydrated[0].relative_path);
    let orig = fs::read_to_string(&target_file).unwrap();
    fs::write(&target_file, format!("{orig}\n# tampered\n")).unwrap();
    assert!(engine.hydrate_handles(&[first_handle], 0, 8192).is_err());
    fs::write(&target_file, orig).unwrap();

    // 5. L2 blast radius emits seams, @surf: tags, and runnable tests
    let (blast, l2_text) = engine.blast_radius(&["backend/src/lib.rs".to_owned()], 2, true, true);
    assert!(!blast.touched_seams.is_empty());
    assert!(l2_text.contains("SEAM [pyo3]"));
    assert!(l2_text.contains("@surf:"));
    assert!(l2_text.contains("RUN pytest py/test_auth_service.py"));
}

#[test]
fn containment_blocks_traversal_env_and_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let ws = dir.path().join("ws");
    let outside = dir.path().join("outside");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&outside).unwrap();
    write_file(&ws, "ok.py", "x = 1\n");
    write_file(&ws, ".env", "SECRET=123\n");
    write_file(&outside, "secret.py", "SECRET = 'outside'\n");

    assert!(matches!(
        read_contained_file(&ws, "../outside/secret.py", 1024),
        Err(ContainmentError::UnsafePath(_))
    ));
    assert!(matches!(
        read_contained_file(&ws, ".env", 1024),
        Err(ContainmentError::UnsafePath(_))
    ));
    assert!(matches!(
        read_contained_file(&ws, ".git/config", 1024),
        Err(ContainmentError::UnsafePath(_))
    ));

    // Junction / symlink containment test
    let link = ws.join("escape");
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd.exe")
            .args([
                "/c",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &outside.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success());
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, &link).unwrap();
    }
    let res = read_contained_file(&ws, "escape/secret.py", 1024);
    let _ = fs::remove_dir(&link).or_else(|_| fs::remove_file(&link));
    assert!(res.is_err());
}

#[test]
fn js_ts_esm_default_reexport_barrel_alias_and_destructuring_resolution() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    write_file(
        root,
        "src/document/builders.js",
        r#"
function group(contents) {
    return [contents];
}
export const indent = (contents) => group(contents);
export { group };
"#,
    );

    write_file(
        root,
        "src/document/printer.js",
        r#"
function printDocToString(doc) {
    return String(doc);
}
export default printDocToString;
"#,
    );

    write_file(
        root,
        "src/document/extra.mjs",
        r#"
export const format = (s) => s.trim();
export function trimLines(s) {
    return format(s);
}
"#,
    );

    write_file(
        root,
        "src/document/index.js",
        r#"
export * as builders from "./builders.js";
export { default as printDoc } from "./printer.js";
export * from "./extra.mjs";
"#,
    );

    write_file(
        root,
        "src/language/print-binary.js",
        r#"
export default function (node) {
    return node;
}
"#,
    );

    write_file(
        root,
        "src/language/printer-obj.js",
        r#"
export default {
    embed(path) {
        return path;
    },
    preprocess: (ast) => ast,
};
"#,
    );

    write_file(
        root,
        "src/language/base.ts",
        r#"
export class BasePrinter {
    emit() {
        return "";
    }
}
"#,
    );

    write_file(
        root,
        "src/language/index.ts",
        r#"
export { BasePrinter as CorePrinter } from "./base";
"#,
    );

    write_file(
        root,
        "src/main/entry.ts",
        r#"
import { builders, printDoc as renderDoc, format, trimLines } from "../document";
import printBin from "../language/print-binary";
import objPrinter from "../language/printer-obj.js";
import { CorePrinter as PrinterSuper } from "../language";
import * as docNs from "../document/index.js";

const { group, indent: ind } = builders;
const { builders: { group: nestedGroup } } = docNs;

export class JsPrinter extends PrinterSuper {
    run = (ast: any) => {
        this.emit();
        group(ast);
        ind(ast);
        nestedGroup(ast);
        renderDoc(ast);
        printBin(ast);
        objPrinter.embed(ast);
        objPrinter.preprocess(ast);
        format(ast);
        docNs.builders.indent(ast);
        return trimLines(ast);
    };
}

export const makePrinter = () => new JsPrinter();
"#,
    );

    let engine = GraphEngine::build(root, false).unwrap();
    let snap = engine.snapshot();

    let sym_in_file = |name: &str, path_suffix: &str| -> u32 {
        snap.live_syms()
            .into_iter()
            .find(|s| {
                s.short_name == name
                    && snap
                        .file(s.file_id)
                        .is_some_and(|f| f.rel_path.ends_with(path_suffix))
            })
            .unwrap_or_else(|| panic!("missing symbol `{name}` in `{path_suffix}`"))
            .sym_id
    };

    let has_edge = |src: u32, dst: u32, rel: RelKind| -> bool {
        snap.fwd_edges(src)
            .iter()
            .any(|&(target, meta)| target == dst && meta.rel_kind() == rel)
    };

    let js_printer_id = sym_in_file("JsPrinter", "src/main/entry.ts");
    let base_printer_id = sym_in_file("BasePrinter", "src/language/base.ts");
    let emit_id = sym_in_file("emit", "src/language/base.ts");
    let run_id = sym_in_file("run", "src/main/entry.ts");
    let make_printer_id = sym_in_file("makePrinter", "src/main/entry.ts");
    let group_id = sym_in_file("group", "src/document/builders.js");
    let indent_id = sym_in_file("indent", "src/document/builders.js");
    let print_doc_id = sym_in_file("printDocToString", "src/document/printer.js");
    let format_id = sym_in_file("format", "src/document/extra.mjs");
    let trim_lines_id = sym_in_file("trimLines", "src/document/extra.mjs");
    let anon_bin_id = sym_in_file("default", "src/language/print-binary.js");
    let embed_id = sym_in_file("embed", "src/language/printer-obj.js");
    let preprocess_id = sym_in_file("preprocess", "src/language/printer-obj.js");

    // Inheritance across barrel + alias
    assert!(has_edge(js_printer_id, base_printer_id, RelKind::Inherits));
    // Inherited `this.emit()` from class arrow-field method `run`
    assert!(has_edge(run_id, emit_id, RelKind::Calls));
    // Destructured + aliased imports through namespace re-export barrel
    assert!(has_edge(run_id, group_id, RelKind::Calls));
    assert!(has_edge(run_id, indent_id, RelKind::Calls));
    // Local arrow fn calling sibling function
    assert!(has_edge(indent_id, group_id, RelKind::Calls));
    // Default export re-exported under alias and imported under another alias
    assert!(has_edge(run_id, print_doc_id, RelKind::Calls));
    // Wildcard re-export from `.mjs` including function named `format`
    assert!(has_edge(run_id, format_id, RelKind::Calls));
    assert!(has_edge(run_id, trim_lines_id, RelKind::Calls));
    assert!(has_edge(trim_lines_id, format_id, RelKind::Calls));
    // Anonymous default function export imported with arbitrary local identifier
    assert!(has_edge(run_id, anon_bin_id, RelKind::Calls));
    // Default-exported object method & arrow property
    assert!(has_edge(run_id, embed_id, RelKind::Calls));
    assert!(has_edge(run_id, preprocess_id, RelKind::Calls));
    // Constructor call `new JsPrinter()`
    assert!(has_edge(make_printer_id, js_printer_id, RelKind::Calls));

    // Destructuring patterns must NEVER leak as garbage symbols
    assert!(
        snap.live_syms()
            .iter()
            .all(|s| !s.short_name.contains('{') && !s.short_name.contains('}'))
    );
}

#[test]
fn js_commonjs_require_module_exports_and_subpath_imports_resolution() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    write_file(
        root,
        "lib/math.cjs",
        r#"
function addNums(a, b) {
    return a + b;
}
module.exports = addNums;
"#,
    );

    // Sibling directory with identically named file to prove relative paths never collide across dirs
    write_file(
        root,
        "other/math.cjs",
        r#"
function unrelatedAdd(a, b) {
    return a - b;
}
module.exports = unrelatedAdd;
"#,
    );

    write_file(
        root,
        "lib/helpers.js",
        r#"
exports.sanitize = (s) => s;
module.exports.normalize = function (s) {
    return exports.sanitize(s);
};
"#,
    );

    write_file(
        root,
        "lib/kit.js",
        r#"
const kit = {
    pack(x) {
        return x;
    },
    unpack: (x) => x,
};
module.exports = kit;
"#,
    );

    write_file(
        root,
        "lib/sub/token.js",
        r#"
export function tokenize(s) {
    return s.split(" ");
}
"#,
    );

    write_file(
        root,
        "app/index.js",
        r##"
const sumFn = require("../lib/math");
const { sanitize, normalize: norm } = require("../lib/helpers");
const k = require("../lib/kit");
import { tokenize } from "#sub/token.js";

export function runApp(x) {
    const a = sumFn(1, 2);
    const b = norm(sanitize(x));
    const c = k.pack(k.unpack(b));
    return tokenize(c + a);
}
"##,
    );

    let engine = GraphEngine::build(root, false).unwrap();
    let snap = engine.snapshot();

    let sym_in_file = |name: &str, path_suffix: &str| -> u32 {
        snap.live_syms()
            .into_iter()
            .find(|s| {
                s.short_name == name
                    && snap
                        .file(s.file_id)
                        .is_some_and(|f| f.rel_path.ends_with(path_suffix))
            })
            .unwrap_or_else(|| panic!("missing symbol `{name}` in `{path_suffix}`"))
            .sym_id
    };
    let has_call = |src: u32, dst: u32| -> bool {
        snap.fwd_edges(src)
            .iter()
            .any(|&(target, meta)| target == dst && meta.rel_kind() == RelKind::Calls)
    };

    let run_app = sym_in_file("runApp", "app/index.js");
    let add_nums = sym_in_file("addNums", "lib/math.cjs");
    let unrelated_add = sym_in_file("unrelatedAdd", "other/math.cjs");
    let sanitize = sym_in_file("sanitize", "lib/helpers.js");
    let normalize = sym_in_file("normalize", "lib/helpers.js");
    let pack = sym_in_file("pack", "lib/kit.js");
    let unpack = sym_in_file("unpack", "lib/kit.js");
    let tokenize = sym_in_file("tokenize", "lib/sub/token.js");

    assert!(has_call(run_app, add_nums));
    assert!(!has_call(run_app, unrelated_add));
    assert!(has_call(run_app, sanitize));
    assert!(has_call(run_app, normalize));
    assert!(has_call(normalize, sanitize));
    assert!(has_call(run_app, pack));
    assert!(has_call(run_app, unpack));
    assert!(has_call(run_app, tokenize));

    // Destructured require patterns must NOT create garbage symbols
    assert!(
        snap.live_syms()
            .iter()
            .all(|s| !s.short_name.contains('{') && !s.short_name.contains('}'))
    );
}

#[test]
fn deeply_nested_js_ts_and_rust_asts_do_not_overflow_1mib_stack() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    write_file(
        root,
        "src/helper.js",
        r#"
export function targetHelper(v) {
    return v + 1;
}
"#,
    );

    // 3,000 nested binary additions (Prettier parser stress fixture shape)
    let mut binary_expr = String::from("x");
    for _ in 0..3_000 {
        binary_expr.push_str(" + x");
    }
    let deep_binary_js = format!(
        "import {{ targetHelper }} from './helper.js';\n\
         export function deepBinary(x) {{\n\
             const sum = {binary_expr};\n\
             return targetHelper(sum);\n\
         }}\n"
    );
    write_file(root, "src/deep_binary.js", &deep_binary_js);

    // 2,600 nested parenthesized expressions + 2,600 chained member/call expressions
    let paren_depth = 2_600usize;
    let mut paren_expr = String::with_capacity(paren_depth * 2 + 24);
    for _ in 0..paren_depth {
        paren_expr.push('(');
    }
    paren_expr.push_str("targetHelper(1)");
    for _ in 0..paren_depth {
        paren_expr.push(')');
    }
    let mut chain_expr = String::from("obj");
    for _ in 0..2_600 {
        chain_expr.push_str(".step()");
    }
    let deep_parens_calls_js = format!(
        "import {{ targetHelper }} from './helper.js';\n\
         export function deepParensAndCalls(obj) {{\n\
             const a = {paren_expr};\n\
             const b = {chain_expr};\n\
             return a + b;\n\
         }}\n"
    );
    write_file(root, "src/deep_parens_and_calls.js", &deep_parens_calls_js);

    // 2,500 nested TypeScript parenthesized/binary expressions inside exported arrow + nested object
    let mut ts_expr = String::with_capacity(2_500 * 2 + 32);
    for _ in 0..2_500 {
        ts_expr.push('(');
    }
    ts_expr.push_str("targetHelper(x as number)");
    for _ in 0..2_500 {
        ts_expr.push(')');
    }
    let deep_ts = format!(
        "import {{ targetHelper }} from './helper.js';\n\
         export const runTs = (x: number): number => {{\n\
             const nested = {{ inner: {{ val: {ts_expr} }} }};\n\
             return nested.inner.val;\n\
         }};\n"
    );
    write_file(root, "src/deep_ts.ts", &deep_ts);

    // Deeply nested Rust `use` braces + 2,500 nested parenthesized Rust expressions
    let mut rust_use = String::from("use a::");
    for i in 0..64 {
        rust_use.push_str(&format!("{{m{i}::"));
    }
    rust_use.push_str("leaf");
    for _ in 0..64 {
        rust_use.push('}');
    }
    rust_use.push_str(";\n");
    let mut rust_paren = String::with_capacity(2_500 * 2 + 16);
    for _ in 0..2_500 {
        rust_paren.push('(');
    }
    rust_paren.push_str("rust_helper()");
    for _ in 0..2_500 {
        rust_paren.push(')');
    }
    let deep_rs = format!(
        "{rust_use}\
         pub fn rust_helper() -> usize {{ 1 }}\n\
         pub fn deep_rust_caller() -> usize {{\n\
             {rust_paren}\n\
         }}\n"
    );
    write_file(root, "src/deep_rust.rs", &deep_rs);

    let root_owned = root.to_path_buf();
    let handle = std::thread::Builder::new()
        .name("graph-core-1mib-stack".to_owned())
        .stack_size(1024 * 1024)
        .spawn(move || {
            // Also constrain Rayon's worker stack to 1 MiB so parallel tree-sitter
            // extraction cannot hide behind a larger default worker stack.
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(1)
                .stack_size(1024 * 1024)
                .build()
                .expect("build 1 MiB rayon pool");
            let engine = pool
                .install(|| GraphEngine::build(&root_owned, false))
                .expect("GraphEngine::build must not fail or overflow 1 MiB stack");
            let snap = engine.snapshot();

            let sym_in_file = |name: &str, path_suffix: &str| -> u32 {
                snap.live_syms()
                    .into_iter()
                    .find(|s| {
                        s.short_name == name
                            && snap
                                .file(s.file_id)
                                .is_some_and(|f| f.rel_path.ends_with(path_suffix))
                    })
                    .unwrap_or_else(|| panic!("missing symbol `{name}` in `{path_suffix}`"))
                    .sym_id
            };
            let has_call = |src: u32, dst: u32| -> bool {
                snap.fwd_edges(src)
                    .iter()
                    .any(|&(target, meta)| target == dst && meta.rel_kind() == RelKind::Calls)
            };

            let target = sym_in_file("targetHelper", "src/helper.js");
            let deep_bin = sym_in_file("deepBinary", "src/deep_binary.js");
            let deep_parens = sym_in_file("deepParensAndCalls", "src/deep_parens_and_calls.js");
            let run_ts = sym_in_file("runTs", "src/deep_ts.ts");
            let rust_helper = sym_in_file("rust_helper", "src/deep_rust.rs");
            let deep_rust_caller = sym_in_file("deep_rust_caller", "src/deep_rust.rs");

            assert!(has_call(deep_bin, target));
            assert!(has_call(deep_parens, target));
            assert!(has_call(run_ts, target));
            assert!(has_call(deep_rust_caller, rust_helper));
        })
        .expect("spawn 1 MiB test thread");

    handle
        .join()
        .expect("1 MiB stack thread panicked or overflowed");
}

#[test]
fn s3a_gc_01_persists_communities_and_restores_cold_open_merkle_and_scip_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    write_file(
        root,
        "a.py",
        r#"
def compute_score(x: int) -> int:
    return x * 2
"#,
    );
    write_file(
        root,
        "b.py",
        r#"
from a import compute_score

def use_score(v: int) -> int:
    return compute_score(v) + 1
"#,
    );

    let initial_merkle = {
        let engine = GraphEngine::build(root, true).unwrap();
        assert!(engine.status().community_count > 0);
        let snap = engine.snapshot();
        let sym_a = snap.lookup_ident("compute_score")[0];
        assert_ne!(snap.sym(sym_a).unwrap().community_id, 0);
        engine.status().merkle_root
    };

    // Verify persisted `.aegis/graph.1.csr` directly contains non-zero community_ids
    let csr = MmapCsr::open_mmap(&root.join(".aegis/graph.1.csr")).unwrap();
    let mut non_zero_comms = 0usize;
    for sid in 0..csr.header().sym_count {
        let sv = csr.sym(sid).unwrap();
        if sv.kind != SymKind::File && sv.community_id != 0 {
            non_zero_comms += 1;
        }
    }
    assert!(
        non_zero_comms >= 2,
        "persisted CSR must store non-zero community_id values"
    );
    drop(csr);

    // Cold reopen via `open_or_build()`
    let reopened = GraphEngine::open_or_build(root).unwrap();
    assert_eq!(reopened.status().merkle_root, initial_merkle);
    assert!(reopened.status().community_count > 0);

    // 1. Dynamic coverage ingestion on cold-reopened engine must NOT be a 0-edge no-op
    let cov_json = serde_json::json!({
        "files": {
            "a.py": { "executed_lines": [2, 3] }
        }
    });
    let cov_rep = reopened.ingest_coverage_bytes(cov_json.to_string().as_bytes());
    assert_eq!(cov_rep.files_matched, 1);
    assert!(cov_rep.symbols_covered >= 1);

    // 2. SCIP ingestion on cold-reopened engine must NOT be a 0-edge no-op
    let scip_index = ScipIndex {
        documents: vec![
            ScipDocument {
                relative_path: "a.py".to_owned(),
                language: "python".to_owned(),
                occurrences: vec![ScipOccurrence {
                    range: vec![1, 4, 1, 17],
                    symbol: "scip-python py a compute_score().".to_owned(),
                    symbol_roles: 1,
                }],
                symbols: vec![],
            },
            ScipDocument {
                relative_path: "b.py".to_owned(),
                language: "python".to_owned(),
                occurrences: vec![
                    ScipOccurrence {
                        range: vec![3, 4, 3, 13],
                        symbol: "scip-python py b use_score().".to_owned(),
                        symbol_roles: 1,
                    },
                    ScipOccurrence {
                        range: vec![4, 11, 4, 24],
                        symbol: "scip-python py a compute_score().".to_owned(),
                        symbol_roles: 0,
                    },
                ],
                symbols: vec![],
            },
        ],
        external_symbols: vec![],
    };
    let scip_rep = reopened
        .ingest_scip_bytes(&encode_scip_index(&scip_index))
        .unwrap();
    assert_eq!(scip_rep.definitions_matched, 2);
    assert!(scip_rep.compiler_proven_edges_added >= 1);

    // 3. Edit `a.py` only -> `new_merkle` MUST hash ALL live files (`a.py` + `b.py`)
    // and lazily hydrate + re-resolve clean reverse importer `b.py`!
    write_file(
        root,
        "a.py",
        r#"
def compute_score(x: int, factor: int = 3) -> int:
    return x * factor
"#,
    );
    let inc = reopened.apply_dirty_paths(&["a.py"]).unwrap();
    assert_eq!(inc.files_reparsed, 1);
    assert!(
        inc.reverse_importers_reresolved >= 1,
        "clean reverse importer b.py must be re-resolved on cold-opened engine"
    );

    let full_rebuild = GraphEngine::build(root, false).unwrap();
    assert_eq!(
        reopened.status().merkle_root,
        full_rebuild.status().merkle_root,
        "incremental merkle_root on cold-opened engine must include clean CSR files"
    );
}

#[test]
fn s3a_gc_02_and_03_compact_remaps_reflect_and_uses_real_system_time() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    write_file(root, "a.py", "def doomed_fn():\n    return 1\n");
    write_file(root, "b.py", "def surviving_fn():\n    return 2\n");

    let engine = GraphEngine::build(root, true).unwrap();
    let sym_b_old = engine.snapshot().lookup_ident("surviving_fn")[0];
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;

    // Delete `a.py` so `sym_id`s shift during compaction
    fs::remove_file(root.join("a.py")).unwrap();
    engine.apply_dirty_paths(&["a.py"]).unwrap();

    // Mark surviving symbol as Deprecated twice
    engine.record_reflect(sym_b_old, false, now_ms);
    let v_before = engine.record_reflect(sym_b_old, false, now_ms + 1);
    assert_eq!(
        v_before.disposition,
        aegis_graph_core::store::bitemporal::ReflectDisposition::Deprecated
    );

    // S3A-GC-02: compact must remap BiTemporalReflectStore to post-compaction sym_id
    engine.compact(true).unwrap();
    let sym_b_new = engine.snapshot().lookup_ident("surviving_fn")[0];
    assert_ne!(sym_b_new, sym_b_old, "expected sym_id shift after deletion");
    let v_after = engine.reflect_verdict(sym_b_new, now_ms + 2);
    assert_eq!(
        v_after.disposition,
        aegis_graph_core::store::bitemporal::ReflectDisposition::Deprecated
    );

    // S3A-GC-03: `retrieve()` uses real SystemTime::now(), decaying old reflect boosts
    write_file(root, "c.py", "def ancient_corroborated():\n    return 42\n");
    let eng2 = GraphEngine::build(root, false).unwrap();
    let sid_c = eng2.snapshot().lookup_ident("ancient_corroborated")[0];
    let day_ms = 86_400_000u64;
    let t_ancient = now_ms.saturating_sub(180 * day_ms);
    eng2.record_reflect(sid_c, true, t_ancient);
    eng2.record_reflect(sid_c, true, t_ancient + 1);

    let fresh_hits = eng2.retrieve_at("ancient_corroborated", 1, t_ancient + 2);
    let decayed_hits = eng2.retrieve("ancient_corroborated", 1);
    assert!(
        decayed_hits[0].fused_score < fresh_hits[0].fused_score,
        "expected 180-day decay at real SystemTime::now(): fresh={}, decayed={}",
        fresh_hits[0].fused_score,
        decayed_hits[0].fused_score
    );
}

#[test]
fn s3a_gc_04_and_05_ppr_test_guard_and_incremental_import_update() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    write_file(
        root,
        "prod.py",
        r#"
def production_worker(x: int) -> int:
    return x + 10
"#,
    );
    write_file(
        root,
        "test_prod.py",
        r#"
from prod import production_worker

def test_worker_smoke():
    assert production_worker(1) == 11
"#,
    );
    write_file(
        root,
        "caller.py",
        r#"
def orphan_caller() -> int:
    return 0
"#,
    );

    let engine = GraphEngine::build(root, false).unwrap();
    let snap = engine.snapshot();
    let prod_sid = snap.lookup_ident("production_worker")[0];

    // S3A-GC-04: Blasting test_prod.py must NEVER classify production_worker as an affected test sym
    let (blast, _) = engine.blast_radius(&["test_prod.py".to_owned()], 2, false, true);
    assert!(!blast.affected_test_syms.contains(&prod_sid));
    assert!(
        blast
            .affected_test_commands
            .iter()
            .all(|cmd| !cmd.contains("production_worker"))
    );

    // S3A-GC-05: Edit `caller.py` to import `prod.py`, then edit `prod.py` -> `caller.py` must be re-resolved
    write_file(
        root,
        "caller.py",
        r#"
from prod import production_worker

def orphan_caller() -> int:
    return production_worker(5)
"#,
    );
    engine.apply_dirty_paths(&["caller.py"]).unwrap();

    write_file(
        root,
        "prod.py",
        r#"
def production_worker(x: int, y: int = 1) -> int:
    return x + y + 10
"#,
    );
    let inc2 = engine.apply_dirty_paths(&["prod.py"]).unwrap();
    assert!(
        inc2.reverse_importers_reresolved >= 1,
        "newly added import in caller.py must enter reverse_importers"
    );
}

#[test]
fn stream2_markdown_sections_doc_refs_and_bounded_query_section() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    write_file(
        root,
        "src/auth.rs",
        r#"
pub fn verify_token_sig(raw: &str) -> bool {
    !raw.is_empty()
}

pub fn compute_digest_v2(data: &[u8]) -> u64 {
    data.len() as u64
}
"#,
    );

    let big_body = "Detail line for architecture stress test.\n".repeat(400);
    write_file(
        root,
        "docs/guide.md",
        &format!(
            r#"---
title: Guide
# ignored_frontmatter_heading
---

# Architecture Overview

Intro text.

## Token Verification

Calls `src/auth.rs::verify_token_sig` and `compute_digest_v2()`.

```python
# NOT a markdown heading inside code fence
def fake_fence_heading():
    pass
```

~~~bash
# ALSO not a heading inside tilde fence
echo hi
~~~

### Deep Subsection

Sub details.

## Oversized Section

{big_body}
"#
        ),
    );

    let engine = GraphEngine::build(root, false).unwrap();
    let snap = engine.snapshot();

    let sections: Vec<_> = snap
        .live_syms()
        .into_iter()
        .filter(|s| s.kind == SymKind::Section)
        .collect();
    let titles: Vec<&str> = sections.iter().map(|s| s.short_name.as_str()).collect();
    assert!(titles.contains(&"Architecture Overview"));
    assert!(titles.contains(&"Token Verification"));
    assert!(titles.contains(&"Deep Subsection"));
    assert!(titles.contains(&"Oversized Section"));
    assert!(!titles.iter().any(|t| t.contains("ignored_frontmatter")));
    assert!(!titles.iter().any(|t| t.contains("NOT a markdown heading")));
    assert!(!titles.iter().any(|t| t.contains("ALSO not a heading")));

    // Doc -> Code `References` edges
    let tok_sec = sections
        .iter()
        .find(|s| s.short_name == "Token Verification")
        .unwrap();
    let verify_id = snap.lookup_ident("verify_token_sig")[0];
    let digest_id = snap.lookup_ident("compute_digest_v2")[0];
    assert!(
        snap.fwd_edges(tok_sec.sym_id)
            .iter()
            .any(|&(dst, m)| dst == verify_id && m.rel_kind() == RelKind::References)
    );
    assert!(
        snap.fwd_edges(tok_sec.sym_id)
            .iter()
            .any(|&(dst, m)| dst == digest_id && m.rel_kind() == RelKind::References)
    );

    // Bounded line-numbered `query_section` (`<= 8000` chars)
    let slice = engine
        .query_section("@sec:docs/guide.md#token-verification", 8000)
        .unwrap()
        .expect("section found");
    assert!(!slice.truncated);
    assert!(slice.text.contains("L10: ## Token Verification"));
    assert!(slice.text.contains("Deep Subsection"));

    let big_slice = engine
        .query_section("@sec:docs/guide.md#oversized-section", 8000)
        .unwrap()
        .expect("oversized section found");
    assert!(big_slice.truncated);
    assert!(big_slice.text.chars().count() <= 8000);
}

#[test]
fn stream2_manifests_safe_mcp_dispatches_to_literal_fallback_and_budgeted_l2() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // Workspace Cargo.toml + subcrate Cargo.toml
    write_file(
        root,
        "Cargo.toml",
        r#"
[package]
name = "root-app"

[dependencies]
sub-engine = { path = "crates/sub-engine" }
"#,
    );
    write_file(
        root,
        "crates/sub-engine/Cargo.toml",
        r#"
[package]
name = "sub-engine"
"#,
    );
    write_file(
        root,
        "crates/sub-engine/src/lib.rs",
        r#"
pub trait TaskRunner {
    fn execute_job(&self) -> usize;
}

pub struct FastRunner;

impl TaskRunner for FastRunner {
    fn execute_job(&self) -> usize {
        7
    }
}

pub fn rare_unique_callback(v: usize) -> usize {
    v + 1
}

pub fn apply_callback(items: Vec<usize>) -> Vec<usize> {
    items.into_iter().map(rare_unique_callback).collect()
}
"#,
    );

    // Python pyproject.toml dependency
    write_file(
        root,
        "py_app/pyproject.toml",
        r#"
[project]
name = "py-app"
dependencies = ["py-core>=1.0"]
"#,
    );
    write_file(
        root,
        "py_core/pyproject.toml",
        r#"
[project]
name = "py-core"
"#,
    );

    // JS package.json dependency
    write_file(
        root,
        "web/package.json",
        r#"{"name": "web-app", "dependencies": {"ui-kit": "^1.0.0"}}"#,
    );
    write_file(root, "ui_kit/package.json", r#"{"name": "ui-kit"}"#);

    // Safe MCP config with sensitive env value that MUST NOT appear anywhere in graph/CSR
    let dummy_secret = ["sentinel", "env", "val", "99999"].join("-");
    write_file(
        root,
        ".mcp.json",
        &format!(
            r#"{{
  "mcpServers": {{
    "aegis_mcp": {{
      "command": "uv",
      "args": ["run", "py_app/server.py"],
      "env": {{
        "AEGIS_API_KEY": "{dummy_secret}"
      }}
    }}
  }}
}}"#
        ),
    );
    write_file(root, "py_app/server.py", "def serve():\n    return True\n");

    let engine = GraphEngine::build(root, true).unwrap();
    let snap = engine.snapshot();

    // 1. Manifest `DependsOn` edges
    let fid_by_path = |p: &str| snap.overlay.file_by_path[p];
    let root_cargo_fid = fid_by_path("Cargo.toml");
    let sub_cargo_fid = fid_by_path("crates/sub-engine/Cargo.toml");
    let root_cargo_file_sym = snap.overlay.syms_by_file[&root_cargo_fid][0];
    let sub_cargo_syms = &snap.overlay.syms_by_file[&sub_cargo_fid];
    assert!(
        snap.fwd_edges(root_cargo_file_sym).iter().any(|&(dst, m)| {
            m.rel_kind() == RelKind::DependsOn && sub_cargo_syms.contains(&dst)
        })
    );

    let py_app_fid = fid_by_path("py_app/pyproject.toml");
    let py_core_fid = fid_by_path("py_core/pyproject.toml");
    let py_app_file_sym = snap.overlay.syms_by_file[&py_app_fid][0];
    let py_core_syms = &snap.overlay.syms_by_file[&py_core_fid];
    assert!(
        snap.fwd_edges(py_app_file_sym)
            .iter()
            .any(|&(dst, m)| { m.rel_kind() == RelKind::DependsOn && py_core_syms.contains(&dst) })
    );

    let web_fid = fid_by_path("web/package.json");
    let uikit_fid = fid_by_path("ui_kit/package.json");
    let web_file_sym = snap.overlay.syms_by_file[&web_fid][0];
    let uikit_syms = &snap.overlay.syms_by_file[&uikit_fid];
    assert!(
        snap.fwd_edges(web_file_sym)
            .iter()
            .any(|&(dst, m)| { m.rel_kind() == RelKind::DependsOn && uikit_syms.contains(&dst) })
    );

    // 2. Safe MCP `RequiresEnv` (key name ONLY, zero secret values in symbols or CSR bytes)
    let mcp_srv_id = snap.lookup_ident("aegis_mcp")[0];
    assert!(snap.fwd_edges(mcp_srv_id).iter().any(|&(dst, m)| {
        m.rel_kind() == RelKind::RequiresEnv
            && snap
                .sym(dst)
                .is_some_and(|s| s.short_name == "env:AEGIS_API_KEY")
    }));
    for s in snap.live_syms() {
        assert!(!s.short_name.contains(&dummy_secret));
        assert!(!s.qualname.contains(&dummy_secret));
        assert!(!s.signature.contains(&dummy_secret));
    }
    let csr_raw = fs::read(root.join(".aegis/graph.1.csr")).unwrap();
    assert!(
        !csr_raw
            .windows(dummy_secret.len())
            .any(|w| w == dummy_secret.as_bytes()),
        "secret value from .mcp.json must NEVER be persisted in CSR"
    );

    // 3. `RelKind::DispatchesTo`: Trait method -> concrete impl method
    let exec_ids = snap.lookup_ident("execute_job");
    assert_eq!(exec_ids.len(), 2);
    assert!(exec_ids.iter().any(|&src| {
        snap.fwd_edges(src)
            .iter()
            .any(|&(dst, m)| m.rel_kind() == RelKind::DispatchesTo && exec_ids.contains(&dst))
    }));

    // 4. Rare-symbol literal caller fallback: `apply_callback` -> `rare_unique_callback`
    let apply_id = snap.lookup_ident("apply_callback")[0];
    let rare_cb_id = snap.lookup_ident("rare_unique_callback")[0];
    assert!(
        snap.fwd_edges(apply_id)
            .iter()
            .any(|&(dst, m)| dst == rare_cb_id && m.rel_kind() == RelKind::Calls)
    );

    // 5. Calibrated `estimate_tokens` (~1.2x BPE) and strictly capped L2 blast radius
    let sample = "0123456789".repeat(10); // 100 bytes -> ~30 calibrated tokens
    assert_eq!(estimate_tokens(&sample), 30);

    let (_, l2_capped) = engine.blast_radius_with_budget(
        &["crates/sub-engine/src/lib.rs".to_owned()],
        3,
        true,
        true,
        96,
    );
    assert!(
        estimate_tokens(&l2_capped) <= 96,
        "L2 blast output exceeded calibrated token budget: {} > 96\n{}",
        estimate_tokens(&l2_capped),
        l2_capped
    );
}
