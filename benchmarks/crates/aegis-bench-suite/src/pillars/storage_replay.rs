//! Pillar 2: Storage, Replay & Crash Durability (`rusqlite` WAL single/batched/rewrite,
//! `redb`, `fjall`, `arrow-ipc` vs AEGIS `BinaryRunEventSegment`,
//! `SegmentedArrowAuditStream`, `AEGCSR2`).
//!
//! Evaluates BOTH `fsync=ON` and `fsync=OFF`, write amplification (physical bytes on disk /
//! logical payload bytes), AND real `SIGKILL` subprocess crash-prefix recovery!

use crate::harness::{
    PillarReportV3, SuiteRunConfig, compare_collected_samples, measure_single_arm,
};
use aegis_bench_datasets::{ScaleTier, generate_scale_free_graph, generate_trace_envelopes};
use aegis_nerve::goal_intake::GoalIntakeProof;
use aegis_nerve::memory::csr_lsm::{CsrLsmEngine, MmapCsrBase, serialize_aegcsr2};
use aegis_nerve::memory::frame::EdgeProvenance;
use aegis_nerve::memory::hypergraph::{HyperEdge, HyperNode, HyperNodeKind};
use aegis_nerve::replay::{
    BinaryRunEventSegment, RunEventLedger, RunEventSegmentArchive, SegmentedArrowAuditStream,
};
use arrow::array::{ArrayRef, BinaryArray, UInt64Array};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::ipc::reader::StreamReader;
use arrow::ipc::writer::StreamWriter;
use arrow::record_batch::RecordBatch;
use fjall::{Config as FjallConfig, PartitionCreateOptions, PersistMode};
use prost::Message as ProstMessage;
use redb::{
    Database as RedbDatabase, Durability as RedbDurability, ReadableTable, TableDefinition,
};
use rusqlite::{Connection, params};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

const REDB_EVENTS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("run_events");

fn dir_physical_bytes(path: &Path) -> u64 {
    if path.is_file() {
        return fs::metadata(path).map_or(0, |m| m.len());
    }
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            total = total.saturating_add(dir_physical_bytes(&p));
        } else if let Ok(meta) = entry.metadata() {
            total = total.saturating_add(meta.len());
        }
    }
    total
}

fn cleanup_file_if_exists(path: &Path) {
    if let Err(err) = fs::remove_file(path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!("warning: cleanup_file_if_exists failed: {err}");
    }
}

fn cleanup_dir_if_exists(path: &Path) {
    if let Err(err) = fs::remove_dir_all(path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        eprintln!("warning: cleanup_dir_if_exists failed: {err}");
    }
}

fn build_run_event_ledger(run_id: u128, event_count: usize) -> RunEventLedger {
    let mut ledger = RunEventLedger::new(run_id);
    if let Ok(proof) = GoalIntakeProof::from_goal_text(
        1,
        [0x11; 32],
        [0x22; 32],
        [0x33; 32],
        "benchmark durable storage replay segment",
        1,
        None,
    ) && let Err(err) = ledger.append_goal_intake_recorded(&proof)
    {
        eprintln!("warning: goal_intake append failed: {err:?}");
    }
    for idx in 1..=event_count {
        let digest = *blake3::hash(&(idx as u64).to_le_bytes()).as_bytes();
        if ledger
            .append_context_pack_built(idx as u128, 256 + (idx as u32 % 1024), digest)
            .is_err()
        {
            break;
        }
    }
    ledger
}

fn build_hypergraph_maps(
    scale: ScaleTier,
    seed: u64,
) -> (BTreeMap<u128, HyperNode>, BTreeMap<u128, HyperEdge>) {
    let node_cap = match scale {
        ScaleTier::S => 500,
        ScaleTier::M => 2_500,
        ScaleTier::L => 10_000,
        ScaleTier::XL => 25_000,
    };
    let g = generate_scale_free_graph(scale, seed, Some(node_cap));
    let mut nodes = BTreeMap::new();
    let mut edges = BTreeMap::new();
    for n in &g.nodes {
        let mut hn = HyperNode::new(n.id as u128, n.label.clone(), HyperNodeKind::Symbol);
        hn.source_file = Some(n.source_file.clone());
        hn.summary = n.summary.clone();
        hn.community_id = Some(n.community_hint);
        nodes.insert(hn.node_id, hn);
    }
    for (idx, e) in g.edges.iter().enumerate() {
        let he = HyperEdge::binary(
            (idx as u128) + 1,
            (e.src as u128) + 1,
            (e.dst as u128) + 1,
            e.relation.clone(),
            EdgeProvenance::Extracted,
            0.9,
            e.weight,
            1_733_400_000_000,
        );
        if he.is_valid() {
            edges.insert(he.hyperedge_id, he);
        }
    }
    (nodes, edges)
}

/// Child-process crash writer invoked via `--internal-crash-writer` for real `SIGKILL` recovery.
pub fn run_crash_writer_subprocess(
    engine: &str,
    target_path: &Path,
    count: usize,
    fsync_on: bool,
) -> Result<(), String> {
    match engine {
        "aegis_binary_segment" => {
            // Write a valid BinaryRunEventSegment header + streaming 184-byte records one by one
            // so mid-stream SIGKILL leaves a genuine partial trailing record for prefix recovery!
            let ledger = build_run_event_ledger(42, count.max(512));
            let tmp_full = target_path.with_extension("full.tmp");
            let _written_hash = BinaryRunEventSegment::write_ledger(&tmp_full, &ledger)
                .map_err(|e| e.to_string())?;
            let full_bytes = fs::read(&tmp_full).map_err(|e| e.to_string())?;
            cleanup_file_if_exists(&tmp_full);

            let mut file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(target_path)
                .map_err(|e| e.to_string())?;
            let hdr_len = BinaryRunEventSegment::header_bytes();
            let rec_len = BinaryRunEventSegment::record_bytes();
            file.write_all(&full_bytes[..hdr_len])
                .map_err(|e| e.to_string())?;
            file.flush().map_err(|e| e.to_string())?;

            let mut off = hdr_len;
            while off < full_bytes.len() {
                let end = (off + rec_len).min(full_bytes.len());
                // Write in 2 halves with tiny pause to expose real torn-tail window to SIGKILL
                let mid = off + (end - off) / 2;
                file.write_all(&full_bytes[off..mid])
                    .map_err(|e| e.to_string())?;
                file.flush().map_err(|e| e.to_string())?;
                std::thread::sleep(Duration::from_micros(250));
                file.write_all(&full_bytes[mid..end])
                    .map_err(|e| e.to_string())?;
                if fsync_on {
                    file.sync_data().map_err(|e| e.to_string())?;
                }
                off = end;
            }
            Ok(())
        }
        "sqlite_wal" => {
            let conn = Connection::open(target_path).map_err(|e| e.to_string())?;
            let sync_pragma = if fsync_on { "FULL" } else { "OFF" };
            conn.execute_batch(&format!(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = {sync_pragma};
                 CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, payload BLOB NOT NULL);"
            ))
            .map_err(|e| e.to_string())?;
            let payload = vec![0xABu8; 256];
            for i in 1..=count {
                conn.execute(
                    "INSERT OR REPLACE INTO events (id, payload) VALUES (?1, ?2)",
                    params![i as i64, &payload],
                )
                .map_err(|e| e.to_string())?;
                if i % 8 == 0 {
                    std::thread::sleep(Duration::from_micros(300));
                }
            }
            Ok(())
        }
        "redb" => {
            let db = RedbDatabase::create(target_path).map_err(|e| e.to_string())?;
            let payload = vec![0xCDu8; 256];
            for i in 1..=count {
                let mut tx = db.begin_write().map_err(|e| e.to_string())?;
                tx.set_durability(if fsync_on {
                    RedbDurability::Immediate
                } else {
                    RedbDurability::None
                });
                {
                    let mut table = tx
                        .open_table(REDB_EVENTS_TABLE)
                        .map_err(|e| e.to_string())?;
                    table
                        .insert(i as u64, payload.as_slice())
                        .map_err(|e| e.to_string())?;
                }
                tx.commit().map_err(|e| e.to_string())?;
                std::thread::sleep(Duration::from_micros(300));
            }
            Ok(())
        }
        other => Err(format!("unknown crash writer engine '{other}'")),
    }
}

fn run_sigkill_crash_recovery_probe(scratch_dir: &Path) -> serde_json::Value {
    let Ok(exe) = std::env::current_exe() else {
        return serde_json::json!({"status": "NOT_VERIFIED", "reason": "current_exe_unavailable"});
    };

    let mut results = serde_json::Map::new();
    for (engine, filename) in [
        ("aegis_binary_segment", "crash_aegis.bin"),
        ("sqlite_wal", "crash_sqlite.db"),
        ("redb", "crash_redb.redb"),
    ] {
        let target = scratch_dir.join(filename);
        let child_res = Command::new(&exe)
            .arg("--internal-crash-writer")
            .arg(engine)
            .arg("--internal-crash-path")
            .arg(&target)
            .arg("--internal-crash-count")
            .arg("2000")
            .arg("--internal-crash-fsync")
            .spawn();

        let Ok(mut child) = child_res else {
            results.insert(
                engine.to_string(),
                serde_json::json!({"recovered": false, "reason": "spawn_failed"}),
            );
            continue;
        };

        // Wait briefly for child to write a real prefix, then terminate abruptly with SIGKILL
        std::thread::sleep(Duration::from_millis(65));
        #[cfg(unix)]
        {
            // SAFETY: child.id() is our own spawned child process PID.
            let rc = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGKILL) };
            if rc != 0 && child.kill().is_err() {
                // Child already terminated.
            }
        }
        #[cfg(not(unix))]
        {
            if child.kill().is_err() {
                // Child already terminated.
            }
        }
        if child.wait().is_err() {
            // Reap error ignored after forced kill.
        }

        let rec_start = Instant::now();
        let entry = match engine {
            "aegis_binary_segment" => {
                match BinaryRunEventSegment::recover_last_valid_prefix_mmap(&target) {
                    Ok(rep) => serde_json::json!({
                        "recovered": true,
                        "recovered_events": rep.recovered_event_count,
                        "trailing_partial_bytes": rep.trailing_partial_bytes,
                        "recovery_us": rec_start.elapsed().as_micros() as u64,
                    }),
                    Err(e) => serde_json::json!({
                        "recovered": false,
                        "error": e,
                    }),
                }
            }
            "sqlite_wal" => match Connection::open(&target) {
                Ok(conn) => {
                    let count: i64 = conn
                        .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
                        .unwrap_or(0);
                    let integrity: String = conn
                        .query_row("PRAGMA quick_check", [], |r| r.get(0))
                        .unwrap_or_else(|_| "error".to_string());
                    serde_json::json!({
                        "recovered": integrity == "ok",
                        "recovered_rows": count,
                        "integrity": integrity,
                        "recovery_us": rec_start.elapsed().as_micros() as u64,
                    })
                }
                Err(e) => serde_json::json!({"recovered": false, "error": e.to_string()}),
            },
            "redb" => match RedbDatabase::open(&target) {
                Ok(db) => {
                    let count = db
                        .begin_read()
                        .ok()
                        .and_then(|tx| tx.open_table(REDB_EVENTS_TABLE).ok())
                        .map(|t| t.iter().map(|it| it.count()).unwrap_or(0))
                        .unwrap_or(0);
                    serde_json::json!({
                        "recovered": true,
                        "recovered_rows": count,
                        "recovery_us": rec_start.elapsed().as_micros() as u64,
                    })
                }
                Err(e) => serde_json::json!({"recovered": false, "error": e.to_string()}),
            },
            _ => serde_json::json!({"recovered": false}),
        };
        results.insert(engine.to_string(), entry);
    }

    serde_json::Value::Object(results)
}

pub fn run(scale: ScaleTier, cfg: &SuiteRunConfig) -> PillarReportV3 {
    let mut report = PillarReportV3::new("storage_replay", scale);
    let record_count = match scale {
        ScaleTier::S => 256,
        ScaleTier::M => 1_024,
        ScaleTier::L => 4_096,
        ScaleTier::XL => 16_384,
    };
    let (envelopes, env_manifest) = generate_trace_envelopes(scale, cfg.seed, Some(record_count));
    report.dataset_manifests.push(env_manifest);

    let encoded_records: Vec<Vec<u8>> = envelopes.iter().map(|e| e.encode_to_vec()).collect();
    let logical_bytes: u64 = encoded_records.iter().map(|b| b.len() as u64).sum();
    let ledger = build_run_event_ledger(1001, record_count);
    let ledger_logical_bytes = (BinaryRunEventSegment::header_bytes()
        + record_count * BinaryRunEventSegment::record_bytes())
        as u64;

    let tmp_root = match tempfile::tempdir() {
        Ok(d) => d,
        Err(e) => {
            report.passed = false;
            report.notes.push(format!("failed creating tempdir: {e}"));
            return report;
        }
    };

    let mut write_amp_map = serde_json::Map::new();

    // 1. SQLite WAL batched (fsync=ON vs fsync=OFF) & single-row commit (bounded subset)
    let mut sqlite_samples_on = Vec::new();
    let mut sqlite_samples_off = Vec::new();
    for fsync_on in [true, false] {
        let mode_tag = if fsync_on { "fsync_on" } else { "fsync_off" };
        let arm_name = format!("sqlite_wal_batched_{mode_tag}");
        let mut last_phys = 0u64;
        let (mut arm, samples, hdr) = measure_single_arm(
            "storage_replay",
            &format!("ledger_write_read_{mode_tag}"),
            &arm_name,
            scale,
            false,
            Some(logical_bytes),
            None,
            cfg,
            |iter| {
                let db_path = tmp_root.path().join(format!("sq_{mode_tag}_{iter}.db"));
                let sync_sql = if fsync_on { "FULL" } else { "OFF" };
                let mut conn = Connection::open(&db_path).map_err(|e| e.to_string())?;
                conn.execute_batch(&format!(
                    "PRAGMA journal_mode = WAL;
                     PRAGMA synchronous = {sync_sql};
                     CREATE TABLE events (id INTEGER PRIMARY KEY, payload BLOB NOT NULL);"
                ))
                .map_err(|e| e.to_string())?;
                {
                    let tx = conn.transaction().map_err(|e| e.to_string())?;
                    {
                        let mut stmt = tx
                            .prepare("INSERT INTO events (id, payload) VALUES (?1, ?2)")
                            .map_err(|e| e.to_string())?;
                        for (idx, payload) in encoded_records.iter().enumerate() {
                            stmt.execute(params![idx as i64, payload.as_slice()])
                                .map_err(|e| e.to_string())?;
                        }
                    }
                    tx.commit().map_err(|e| e.to_string())?;
                }
                let read_count: i64 = conn
                    .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))
                    .map_err(|e| e.to_string())?;
                drop(conn);
                last_phys = fs::metadata(&db_path).map_or(0, |m| m.len())
                    + fs::metadata(db_path.with_extension("db-wal")).map_or(0, |m| m.len());
                cleanup_file_if_exists(&db_path);
                cleanup_file_if_exists(&db_path.with_extension("db-wal"));
                cleanup_file_if_exists(&db_path.with_extension("db-shm"));
                if read_count as usize != encoded_records.len() {
                    return Err("sqlite row count mismatch".to_string());
                }
                Ok((read_count as u64).to_le_bytes().to_vec())
            },
        );
        let wa = if logical_bytes > 0 {
            (last_phys as f64) / (logical_bytes as f64)
        } else {
            0.0
        };
        arm.extra
            .insert("write_amplification".to_string(), serde_json::json!(wa));
        write_amp_map.insert(arm_name, serde_json::json!(wa));
        if let Some(ref rel) = arm.hdr_log_rel_path {
            report.hdr_artifacts.push((rel.clone(), hdr));
        }
        if fsync_on {
            sqlite_samples_on = samples;
        } else {
            sqlite_samples_off = samples;
        }
        report.arms.push(arm);
    }

    // 1b. SQLite WAL single-row autocommit (64-row slice to keep wall time bounded on fsync)
    let single_row_cap = encoded_records.len().min(64);
    let single_row_bytes: u64 = encoded_records[..single_row_cap]
        .iter()
        .map(|b| b.len() as u64)
        .sum();
    let (arm_sq_single, _s_sq_single, hdr_sq_single) = measure_single_arm(
        "storage_replay",
        "single_row_wal_fsync_on",
        "sqlite_wal_single_row_fsync_on",
        scale,
        false,
        Some(single_row_bytes),
        None,
        cfg,
        |iter| {
            let db_path = tmp_root.path().join(format!("sq_single_{iter}.db"));
            let conn = Connection::open(&db_path).map_err(|e| e.to_string())?;
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = FULL;
                 CREATE TABLE events (id INTEGER PRIMARY KEY, payload BLOB NOT NULL);",
            )
            .map_err(|e| e.to_string())?;
            for (idx, payload) in encoded_records[..single_row_cap].iter().enumerate() {
                conn.execute(
                    "INSERT INTO events (id, payload) VALUES (?1, ?2)",
                    params![idx as i64, payload.as_slice()],
                )
                .map_err(|e| e.to_string())?;
            }
            drop(conn);
            cleanup_file_if_exists(&db_path);
            cleanup_file_if_exists(&db_path.with_extension("db-wal"));
            cleanup_file_if_exists(&db_path.with_extension("db-shm"));
            Ok((single_row_cap as u64).to_le_bytes().to_vec())
        },
    );
    if let Some(ref rel) = arm_sq_single.hdr_log_rel_path {
        report.hdr_artifacts.push((rel.clone(), hdr_sq_single));
    }
    report.arms.push(arm_sq_single);

    // 2. redb (`Durability::Immediate` vs `Durability::None`)
    let mut redb_samples_on = Vec::new();
    for fsync_on in [true, false] {
        let mode_tag = if fsync_on { "fsync_on" } else { "fsync_off" };
        let arm_name = format!("redb_batched_{mode_tag}");
        let mut last_phys = 0u64;
        let (mut arm, samples, hdr) = measure_single_arm(
            "storage_replay",
            &format!("ledger_write_read_{mode_tag}"),
            &arm_name,
            scale,
            false,
            Some(logical_bytes),
            None,
            cfg,
            |iter| {
                let db_path = tmp_root.path().join(format!("redb_{mode_tag}_{iter}.redb"));
                let db = RedbDatabase::create(&db_path).map_err(|e| e.to_string())?;
                {
                    let mut tx = db.begin_write().map_err(|e| e.to_string())?;
                    tx.set_durability(if fsync_on {
                        RedbDurability::Immediate
                    } else {
                        RedbDurability::None
                    });
                    {
                        let mut table = tx
                            .open_table(REDB_EVENTS_TABLE)
                            .map_err(|e| e.to_string())?;
                        for (idx, payload) in encoded_records.iter().enumerate() {
                            table
                                .insert(idx as u64, payload.as_slice())
                                .map_err(|e| e.to_string())?;
                        }
                    }
                    tx.commit().map_err(|e| e.to_string())?;
                }
                let rtx = db.begin_read().map_err(|e| e.to_string())?;
                let table = rtx
                    .open_table(REDB_EVENTS_TABLE)
                    .map_err(|e| e.to_string())?;
                let count = table.iter().map_err(|e| e.to_string())?.count();
                drop(table);
                drop(rtx);
                drop(db);
                last_phys = fs::metadata(&db_path).map_or(0, |m| m.len());
                cleanup_file_if_exists(&db_path);
                if count != encoded_records.len() {
                    return Err("redb count mismatch".to_string());
                }
                Ok((count as u64).to_le_bytes().to_vec())
            },
        );
        let wa = if logical_bytes > 0 {
            (last_phys as f64) / (logical_bytes as f64)
        } else {
            0.0
        };
        arm.extra
            .insert("write_amplification".to_string(), serde_json::json!(wa));
        write_amp_map.insert(arm_name, serde_json::json!(wa));
        if let Some(ref rel) = arm.hdr_log_rel_path {
            report.hdr_artifacts.push((rel.clone(), hdr));
        }
        if fsync_on {
            redb_samples_on = samples;
        }
        report.arms.push(arm);
    }

    // 3. fjall LSM (`PersistMode::SyncAll` vs buffered)
    let mut fjall_samples_on = Vec::new();
    for fsync_on in [true, false] {
        let mode_tag = if fsync_on { "fsync_on" } else { "fsync_off" };
        let arm_name = format!("fjall_lsm_{mode_tag}");
        let mut last_phys = 0u64;
        let (mut arm, samples, hdr) = measure_single_arm(
            "storage_replay",
            &format!("ledger_write_read_{mode_tag}"),
            &arm_name,
            scale,
            false,
            Some(logical_bytes),
            None,
            cfg,
            |iter| {
                let dir = tmp_root.path().join(format!("fjall_{mode_tag}_{iter}"));
                let ks = FjallConfig::new(&dir).open().map_err(|e| e.to_string())?;
                let part = ks
                    .open_partition("events", PartitionCreateOptions::default())
                    .map_err(|e| e.to_string())?;
                for (idx, payload) in encoded_records.iter().enumerate() {
                    part.insert((idx as u64).to_be_bytes(), payload.as_slice())
                        .map_err(|e| e.to_string())?;
                }
                if fsync_on {
                    ks.persist(PersistMode::SyncAll)
                        .map_err(|e| e.to_string())?;
                }
                let count = part.iter().count();
                drop(part);
                drop(ks);
                last_phys = dir_physical_bytes(&dir);
                cleanup_dir_if_exists(&dir);
                if count != encoded_records.len() {
                    return Err("fjall count mismatch".to_string());
                }
                Ok((count as u64).to_le_bytes().to_vec())
            },
        );
        let wa = if logical_bytes > 0 {
            (last_phys as f64) / (logical_bytes as f64)
        } else {
            0.0
        };
        arm.extra
            .insert("write_amplification".to_string(), serde_json::json!(wa));
        write_amp_map.insert(arm_name, serde_json::json!(wa));
        if let Some(ref rel) = arm.hdr_log_rel_path {
            report.hdr_artifacts.push((rel.clone(), hdr));
        }
        if fsync_on {
            fjall_samples_on = samples;
        }
        report.arms.push(arm);
    }

    // 4. Raw Arrow IPC StreamWriter + StreamReader (`fsync=ON` and `fsync=OFF`)
    let arrow_schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::UInt64, false),
        Field::new("payload", DataType::Binary, false),
    ]));
    let arrow_ids: Vec<u64> = (0..encoded_records.len() as u64).collect();
    let arrow_slices: Vec<&[u8]> = encoded_records.iter().map(Vec::as_slice).collect();
    let arrow_batch = RecordBatch::try_new(
        Arc::clone(&arrow_schema),
        vec![
            Arc::new(UInt64Array::from(arrow_ids)) as ArrayRef,
            Arc::new(BinaryArray::from_vec(arrow_slices)) as ArrayRef,
        ],
    )
    .expect("arrow batch");

    let mut arrow_samples_on = Vec::new();
    for fsync_on in [true, false] {
        let mode_tag = if fsync_on { "fsync_on" } else { "fsync_off" };
        let arm_name = format!("arrow_ipc_stream_{mode_tag}");
        let mut last_phys = 0u64;
        let (mut arm, samples, hdr) = measure_single_arm(
            "storage_replay",
            &format!("ledger_write_read_{mode_tag}"),
            &arm_name,
            scale,
            false,
            Some(logical_bytes),
            None,
            cfg,
            |iter| {
                let path = tmp_root
                    .path()
                    .join(format!("arrow_{mode_tag}_{iter}.arrow"));
                {
                    let file = File::create(&path).map_err(|e| e.to_string())?;
                    let mut writer = StreamWriter::try_new(file, arrow_schema.as_ref())
                        .map_err(|e| e.to_string())?;
                    writer.write(&arrow_batch).map_err(|e| e.to_string())?;
                    writer.finish().map_err(|e| e.to_string())?;
                    if fsync_on {
                        let inner = writer.into_inner().map_err(|e| e.to_string())?;
                        inner.sync_all().map_err(|e| e.to_string())?;
                    }
                }
                let reader =
                    StreamReader::try_new(File::open(&path).map_err(|e| e.to_string())?, None)
                        .map_err(|e| e.to_string())?;
                let mut rows = 0usize;
                for batch in reader {
                    rows += batch.map_err(|e| e.to_string())?.num_rows();
                }
                last_phys = fs::metadata(&path).map_or(0, |m| m.len());
                cleanup_file_if_exists(&path);
                if rows != encoded_records.len() {
                    return Err("arrow ipc row count mismatch".to_string());
                }
                Ok((rows as u64).to_le_bytes().to_vec())
            },
        );
        let wa = if logical_bytes > 0 {
            (last_phys as f64) / (logical_bytes as f64)
        } else {
            0.0
        };
        arm.extra
            .insert("write_amplification".to_string(), serde_json::json!(wa));
        write_amp_map.insert(arm_name, serde_json::json!(wa));
        if let Some(ref rel) = arm.hdr_log_rel_path {
            report.hdr_artifacts.push((rel.clone(), hdr));
        }
        if fsync_on {
            arrow_samples_on = samples;
        }
        report.arms.push(arm);
    }

    // 5. AEGIS `BinaryRunEventSegment` (fsync=ON built-in + mmap verify replay)
    let mut aegis_bin_phys = 0u64;
    let (mut arm_aegis_bin, s_aegis_bin, hdr_aegis_bin) = measure_single_arm(
        "storage_replay",
        "ledger_write_read_fsync_on",
        "aegis_binary_run_event_segment",
        scale,
        true,
        Some(ledger_logical_bytes),
        None,
        cfg,
        |iter| {
            let path = tmp_root.path().join(format!("aegis_bin_{iter}.bin"));
            let payload_hash =
                BinaryRunEventSegment::write_ledger(&path, &ledger).map_err(|e| e.to_string())?;
            let recovered = BinaryRunEventSegment::read_ledger_mmap(&path, payload_hash)
                .map_err(|e| e.to_string())?;
            aegis_bin_phys = fs::metadata(&path).map_or(0, |m| m.len());
            cleanup_file_if_exists(&path);
            if recovered.len() != ledger.len() || !recovered.verify_hash_chain() {
                return Err("aegis binary segment verification mismatch".to_string());
            }
            Ok(payload_hash.to_vec())
        },
    );
    let bin_wa = if ledger_logical_bytes > 0 {
        (aegis_bin_phys as f64) / (ledger_logical_bytes as f64)
    } else {
        0.0
    };
    arm_aegis_bin
        .extra
        .insert("write_amplification".to_string(), serde_json::json!(bin_wa));
    write_amp_map.insert(
        "aegis_binary_run_event_segment".to_string(),
        serde_json::json!(bin_wa),
    );
    if let Some(ref rel) = arm_aegis_bin.hdr_log_rel_path {
        report.hdr_artifacts.push((rel.clone(), hdr_aegis_bin));
    }
    report.arms.push(arm_aegis_bin);

    // 6. AEGIS `SegmentedArrowAuditStream` (fsync + commit sidecar + manifest recovery)
    let mut aegis_seg_phys = 0u64;
    let (mut arm_aegis_seg, s_aegis_seg, hdr_aegis_seg) = measure_single_arm(
        "storage_replay",
        "ledger_write_read_fsync_on",
        "aegis_segmented_arrow_audit_stream",
        scale,
        true,
        Some(ledger_logical_bytes),
        None,
        cfg,
        |iter| {
            let dir = tmp_root.path().join(format!("aegis_seg_{iter}"));
            let mut stream =
                SegmentedArrowAuditStream::create(&dir, ledger.run_id, record_count.max(64))
                    .map_err(|e| e.to_string())?;
            stream
                .append_events(ledger.events())
                .map_err(|e| e.to_string())?;
            let manifest = stream.finish().map_err(|e| e.to_string())?;
            let recovered_manifest =
                RunEventSegmentArchive::recover_manifest_from_segments(&dir, ledger.run_id)
                    .map_err(|e| e.to_string())?;
            aegis_seg_phys = dir_physical_bytes(&dir);
            cleanup_dir_if_exists(&dir);
            if recovered_manifest.entries.len() != manifest.entries.len() {
                return Err("segmented arrow manifest count mismatch".to_string());
            }
            Ok((recovered_manifest.entries.len() as u64)
                .to_le_bytes()
                .to_vec())
        },
    );
    let seg_wa = if ledger_logical_bytes > 0 {
        (aegis_seg_phys as f64) / (ledger_logical_bytes as f64)
    } else {
        0.0
    };
    arm_aegis_seg
        .extra
        .insert("write_amplification".to_string(), serde_json::json!(seg_wa));
    write_amp_map.insert(
        "aegis_segmented_arrow_audit_stream".to_string(),
        serde_json::json!(seg_wa),
    );
    if let Some(ref rel) = arm_aegis_seg.hdr_log_rel_path {
        report.hdr_artifacts.push((rel.clone(), hdr_aegis_seg));
    }
    report.arms.push(arm_aegis_seg);

    // 7. AEGIS `AEGCSR2` atomic CSR snapshot write + zero-copy mmap open + BLAKE3 verify
    let (hg_nodes, hg_edges) = build_hypergraph_maps(scale, cfg.seed);
    let csr_preview_bytes = serialize_aegcsr2(&hg_nodes, &hg_edges);
    let csr_byte_len = csr_preview_bytes.len() as u64;
    let (arm_aegcsr2, _s_aegcsr2, hdr_aegcsr2) = measure_single_arm(
        "storage_replay",
        "csr_snapshot_persist_mmap",
        "aegis_aegcsr2_mmap",
        scale,
        true,
        Some(csr_byte_len),
        Some(csr_byte_len),
        cfg,
        |iter| {
            let path = tmp_root.path().join(format!("aegcsr2_{iter}.csr"));
            CsrLsmEngine::write_base_atomic(&path, &hg_nodes, &hg_edges)
                .map_err(|e| e.to_string())?;
            let mapped = MmapCsrBase::open(&path).map_err(|e| e.to_string())?;
            let cnt = mapped.node_count();
            let digest = mapped.base_checksum().unwrap_or([0u8; 32]);
            drop(mapped);
            cleanup_file_if_exists(&path);
            if cnt != hg_nodes.len() {
                return Err("aegcsr2 node count mismatch".to_string());
            }
            Ok(digest.to_vec())
        },
    );
    if let Some(ref rel) = arm_aegcsr2.hdr_log_rel_path {
        report.hdr_artifacts.push((rel.clone(), hdr_aegcsr2));
    }
    report.arms.push(arm_aegcsr2);

    // 8. Real SIGKILL crash-prefix recovery probe (once per pillar run)
    let crash_probe = run_sigkill_crash_recovery_probe(tmp_root.path());
    report.extra_metrics.insert(
        "write_amplification_by_engine".to_string(),
        serde_json::Value::Object(write_amp_map),
    );
    report
        .extra_metrics
        .insert("sigkill_crash_recovery".to_string(), crash_probe);

    // Paired Holm-Bonferroni comparisons (fsync=ON apples-to-apples)
    let mut pair_labels = Vec::new();
    let pairs: Vec<(&str, &str, &str, &[f64], &[f64])> = vec![
        (
            "sqlite_vs_aegis_binary_fsync_on",
            "sqlite_wal_batched_fsync_on",
            "aegis_binary_run_event_segment",
            &sqlite_samples_on,
            &s_aegis_bin,
        ),
        (
            "redb_vs_aegis_binary_fsync_on",
            "redb_batched_fsync_on",
            "aegis_binary_run_event_segment",
            &redb_samples_on,
            &s_aegis_bin,
        ),
        (
            "fjall_vs_aegis_binary_fsync_on",
            "fjall_lsm_fsync_on",
            "aegis_binary_run_event_segment",
            &fjall_samples_on,
            &s_aegis_bin,
        ),
        (
            "arrow_vs_aegis_segmented_arrow",
            "arrow_ipc_stream_fsync_on",
            "aegis_segmented_arrow_audit_stream",
            &arrow_samples_on,
            &s_aegis_seg,
        ),
        (
            "sqlite_fsync_on_vs_off",
            "sqlite_wal_batched_fsync_on",
            "sqlite_wal_batched_fsync_off",
            &sqlite_samples_on,
            &sqlite_samples_off,
        ),
    ];
    for (cid, a_name, b_name, sa, sb) in pairs {
        if let Ok(comp) = compare_collected_samples("storage_replay", cid, scale, sa, sb, cfg) {
            report.paired_comparisons.push(comp);
            pair_labels.push((a_name.to_string(), b_name.to_string()));
        }
    }
    report.finalize_holm_and_winners(&pair_labels);
    report
}
