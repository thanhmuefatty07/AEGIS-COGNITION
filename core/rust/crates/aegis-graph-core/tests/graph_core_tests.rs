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
