//! Durable semantic-memory lifecycle owned by the local Rust store.
//!
//! Session search is a rebuildable projection. This module owns the
//! user-visible memory record state and its semantic events; it deliberately
//! does not promote a candidate to physical execution authority.

use crate::memory::nudge::MemoryCandidate;
use blake3::Hasher;
use rusqlite::{
    Connection, OptionalExtension, Transaction, TransactionBehavior, backup::Backup, params,
};
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_MEMORY_CONTENT_BYTES: usize = 16 * 1024 * 1024;
const MAX_MEMORY_QUERY_BYTES: usize = 64 * 1024;
const MAX_FILE_RELATION_PROJECT_ID_BYTES: usize = 256;
const MAX_FILE_RELATION_SOURCE_REVISION_BYTES: usize = 256;
const MAX_FILE_RELATION_PATH_BYTES: usize = 4096;
pub const MAX_FILE_RELATION_CONTEXT_RESULTS: usize = 8;
pub const MAX_FILE_RELATION_PAGE_SIZE: usize = 100;
pub const DEFAULT_MEMORY_KIND: &str = "SEMANTIC_FACT";

/// Kinds accepted by the semantic-memory repository. Physical execution
/// artifacts are intentionally absent: they have a separate authority path.
pub const MEMORY_KINDS: [&str; 7] = [
    DEFAULT_MEMORY_KIND,
    "USER_ASSERTION",
    "USER_PREFERENCE",
    "USER_WORKFLOW",
    "PROCEDURAL_SKILL",
    "SOURCE_OBSERVED",
    "EXTERNAL_EVIDENCE",
];

#[derive(Debug)]
pub enum MemoryRepositoryError {
    Sqlite(rusqlite::Error),
    Io(String),
    InvalidInput(&'static str),
    Conflict(&'static str),
    PermissionDenied,
    IdempotencyConflict,
    CommittedIndexPending { memory_id: u128, cause: String },
}

impl From<rusqlite::Error> for MemoryRepositoryError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryRecordView {
    pub memory_id: u128,
    pub owner_id: String,
    pub scope_kind: String,
    pub memory_kind: String,
    pub lifecycle: String,
    pub validation: String,
    pub validation_basis: Option<String>,
    pub validation_reason: Option<String>,
    pub revision: u64,
    pub observed_at_ms: u64,
    pub content_hash: Option<[u8; 32]>,
    pub content: Option<String>,
    pub source_session_id: Option<u128>,
    pub nudge_id: Option<u128>,
    pub nudge_hash: Option<[u8; 32]>,
    pub candidate_hash: Option<[u8; 32]>,
    pub relevance_score_micros: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryNudgeProvenance {
    pub source_session_id: u128,
    pub nudge_id: u128,
    pub nudge_hash: [u8; 32],
    pub candidate_hash: [u8; 32],
    pub relevance_score_micros: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryFileRelationView {
    pub relation_id: u128,
    pub memory_id: u128,
    pub scope_kind: String,
    pub project_id: String,
    pub relative_path: String,
    pub source_revision: String,
    pub source_content_hash: [u8; 32],
    pub memory_revision: u64,
    pub memory_content_hash: [u8; 32],
    pub created_at_ms: u64,
    pub memory_lifecycle: String,
    pub memory_validation: String,
    pub memory_content_current: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryFileRelationCursor {
    pub created_at_ms: u64,
    pub relation_id: u128,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryFileRelationPage {
    pub relations: Vec<MemoryFileRelationView>,
    pub next_cursor: Option<MemoryFileRelationCursor>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryCaptureOutcome {
    pub content_hash: [u8; 32],
    pub created: bool,
    pub index_pending: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct MemoryReflectionView {
    pub memory_id: u128,
    pub owner_id: String,
    pub scope_kind: String,
    pub supporting_count: u32,
    pub contradicting_count: u32,
    pub last_reflected_at_ms: u64,
    pub code_fingerprint_hex: Option<String>,
    pub verdict: crate::memory::fidelity::ExperientialReflectVerdict,
}

pub struct MemoryRepository {
    connection: Connection,
}

type MemoryStateRow = (String, i64, Option<Vec<u8>>, Option<String>);
type CurrentMemoryRow = (String, String, i64, Option<Vec<u8>>, Option<String>);
type DuplicateRelationRow = (String, String, Vec<u8>, i64, Vec<u8>);

struct StoredMemoryFileRelation {
    relation_id: String,
    memory_id: String,
    scope_kind: String,
    project_id: String,
    relative_path: String,
    source_revision: String,
    source_content_hash: Vec<u8>,
    memory_revision: i64,
    memory_content_hash: Vec<u8>,
    created_at_ms: i64,
    memory_lifecycle: String,
    memory_validation: String,
    memory_content_current: bool,
}

fn valid_scope(scope_kind: &str) -> bool {
    matches!(
        scope_kind,
        "USER_PRIVATE" | "AGENT_PRIVATE" | "SESSION" | "PROJECT" | "EXTERNAL"
    )
}

fn valid_memory_kind(memory_kind: &str) -> bool {
    MEMORY_KINDS.contains(&memory_kind)
}

fn hash_content(memory_id: u128, owner_id: &str, scope_kind: &str, content: &str) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(b"aegis-memory-content-v1");
    hasher.update(&[0]);
    hasher.update(&memory_id.to_le_bytes());
    hasher.update(owner_id.as_bytes());
    hasher.update(&[0]);
    hasher.update(scope_kind.as_bytes());
    hasher.update(&[0]);
    hasher.update(content.as_bytes());
    *hasher.finalize().as_bytes()
}

fn hash_request(
    request_id: u128,
    memory_id: u128,
    owner_id: &str,
    scope_kind: &str,
    content: &str,
) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(b"aegis-memory-request-v1");
    hasher.update(&[0]);
    hasher.update(&request_id.to_le_bytes());
    hasher.update(&memory_id.to_le_bytes());
    hasher.update(owner_id.as_bytes());
    hasher.update(&[0]);
    hasher.update(scope_kind.as_bytes());
    hasher.update(&[0]);
    hasher.update(content.as_bytes());
    *hasher.finalize().as_bytes()
}

fn decode_hash(value: Option<Vec<u8>>) -> Result<Option<[u8; 32]>, MemoryRepositoryError> {
    value
        .map(|bytes| {
            bytes
                .try_into()
                .map_err(|_| MemoryRepositoryError::Conflict("invalid stored content hash"))
        })
        .transpose()
}

fn parse_id(value: String) -> Result<u128, MemoryRepositoryError> {
    value
        .parse::<u128>()
        .map_err(|_| MemoryRepositoryError::Conflict("invalid stored memory id"))
}

fn parse_optional_id(value: Option<String>) -> Result<Option<u128>, MemoryRepositoryError> {
    value.map(parse_id).transpose()
}

fn parse_u64(value: i64) -> Result<u64, MemoryRepositoryError> {
    u64::try_from(value).map_err(|_| MemoryRepositoryError::Conflict("invalid stored integer"))
}

fn validate_identity(
    subject_id: &str,
    owner_id: &str,
    scope_kind: &str,
    timestamp_ms: u64,
) -> Result<(), MemoryRepositoryError> {
    if subject_id.trim().is_empty()
        || subject_id.len() > 256
        || owner_id.trim().is_empty()
        || owner_id.len() > 256
        || !valid_scope(scope_kind)
        || scope_kind.len() > 64
        || timestamp_ms == 0
    {
        return Err(MemoryRepositoryError::InvalidInput(
            "invalid memory access identity",
        ));
    }
    Ok(())
}

fn validate_file_relation_target(
    project_id: &str,
    relative_path: &str,
) -> Result<(), MemoryRepositoryError> {
    let drive_absolute = relative_path.as_bytes().get(1) == Some(&b':')
        && relative_path
            .as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_alphabetic());
    if project_id.trim().is_empty()
        || project_id.len() > MAX_FILE_RELATION_PROJECT_ID_BYTES
        || project_id.chars().any(char::is_control)
        || relative_path.is_empty()
        || relative_path.len() > MAX_FILE_RELATION_PATH_BYTES
        || relative_path.starts_with('/')
        || drive_absolute
        || relative_path.contains('\\')
        || relative_path.chars().any(char::is_control)
        || relative_path.split('/').any(|part| {
            part.is_empty()
                || matches!(part, "." | "..")
                || part.eq_ignore_ascii_case(".git")
                || part.eq_ignore_ascii_case(".aegis")
        })
    {
        return Err(MemoryRepositoryError::InvalidInput(
            "invalid project or normalized relative path",
        ));
    }
    Ok(())
}

fn validate_file_relation_input(
    relation_id: u128,
    memory_id: u128,
    project_id: &str,
    relative_path: &str,
    source_revision: &str,
    memory_revision: u64,
    observed_at_ms: u64,
) -> Result<(), MemoryRepositoryError> {
    if relation_id == 0 || memory_id == 0 || memory_revision == 0 || observed_at_ms == 0 {
        return Err(MemoryRepositoryError::InvalidInput(
            "file relation identifiers, revision, and time must be non-zero",
        ));
    }
    if source_revision.trim().is_empty()
        || source_revision.len() > MAX_FILE_RELATION_SOURCE_REVISION_BYTES
        || source_revision.chars().any(char::is_control)
    {
        return Err(MemoryRepositoryError::InvalidInput(
            "invalid source revision",
        ));
    }
    if i64::try_from(memory_revision).is_err() || i64::try_from(observed_at_ms).is_err() {
        return Err(MemoryRepositoryError::InvalidInput(
            "file relation revision or time is out of range",
        ));
    }
    validate_file_relation_target(project_id, relative_path)
}

fn stored_file_relation_from_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<StoredMemoryFileRelation> {
    Ok(StoredMemoryFileRelation {
        relation_id: row.get(0)?,
        memory_id: row.get(1)?,
        scope_kind: row.get(2)?,
        project_id: row.get(3)?,
        relative_path: row.get(4)?,
        source_revision: row.get(5)?,
        source_content_hash: row.get(6)?,
        memory_revision: row.get(7)?,
        memory_content_hash: row.get(8)?,
        created_at_ms: row.get(9)?,
        memory_lifecycle: row.get(10)?,
        memory_validation: row.get(11)?,
        memory_content_current: row.get(12)?,
    })
}

fn decode_stored_file_relation(
    row: StoredMemoryFileRelation,
) -> Result<MemoryFileRelationView, MemoryRepositoryError> {
    Ok(MemoryFileRelationView {
        relation_id: parse_id(row.relation_id)?,
        memory_id: parse_id(row.memory_id)?,
        scope_kind: row.scope_kind,
        project_id: row.project_id,
        relative_path: row.relative_path,
        source_revision: row.source_revision,
        source_content_hash: row
            .source_content_hash
            .try_into()
            .map_err(|_| MemoryRepositoryError::Conflict("invalid stored source content hash"))?,
        memory_revision: parse_u64(row.memory_revision)?,
        memory_content_hash: row
            .memory_content_hash
            .try_into()
            .map_err(|_| MemoryRepositoryError::Conflict("invalid stored memory content hash"))?,
        created_at_ms: parse_u64(row.created_at_ms)?,
        memory_lifecycle: row.memory_lifecycle,
        memory_validation: row.memory_validation,
        memory_content_current: row.memory_content_current,
    })
}

const SELECT_MEMORY_FILE_RELATION: &str =
    "SELECT relation.relation_id, relation.memory_id, relation.scope_kind,
            relation.project_id, relation.relative_path, relation.source_revision,
            relation.source_content_hash, relation.memory_revision,
            relation.memory_content_hash, relation.created_at_ms,
            memory.lifecycle, memory.validation,
            COALESCE(
                memory.content_hash = relation.memory_content_hash AND memory.content IS NOT NULL,
                0
            )
     FROM memory_file_relations relation
     JOIN memory_records memory
       ON memory.memory_id = relation.memory_id
      AND memory.owner_id = relation.owner_id
      AND memory.scope_kind = relation.scope_kind";

fn load_memory_file_relation(
    connection: &Connection,
    relation_id: u128,
    owner_id: &str,
    scope_kind: &str,
) -> Result<Option<MemoryFileRelationView>, MemoryRepositoryError> {
    let query = format!(
        "{SELECT_MEMORY_FILE_RELATION}
         WHERE relation.relation_id = ?1 AND relation.owner_id = ?2 AND relation.scope_kind = ?3"
    );
    connection
        .query_row(
            &query,
            params![relation_id.to_string(), owner_id, scope_kind],
            stored_file_relation_from_row,
        )
        .optional()?
        .map(decode_stored_file_relation)
        .transpose()
}

fn current_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

fn ensure_column(
    connection: &Connection,
    table: &str,
    definition: &str,
) -> Result<(), MemoryRepositoryError> {
    let column =
        definition
            .split_whitespace()
            .next()
            .ok_or(MemoryRepositoryError::InvalidInput(
                "invalid migration column",
            ))?;
    let mut statement = connection.prepare(&format!("PRAGMA table_info({table})"))?;
    let columns = statement
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    if !columns.iter().any(|existing| existing == column) {
        connection.execute(&format!("ALTER TABLE {table} ADD COLUMN {definition}"), [])?;
    }
    Ok(())
}

impl MemoryRepository {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, MemoryRepositoryError> {
        let mut connection = Connection::open(path)?;
        connection.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS memory_records (
                 memory_id TEXT PRIMARY KEY NOT NULL,
                 owner_id TEXT NOT NULL,
                 scope_kind TEXT NOT NULL,
                 memory_kind TEXT NOT NULL DEFAULT 'SEMANTIC_FACT',
                 content_hash BLOB,
                 content TEXT,
                 lifecycle TEXT NOT NULL,
                 validation TEXT NOT NULL,
                 revision INTEGER NOT NULL,
                 observed_at_ms INTEGER NOT NULL,
                 request_id TEXT NOT NULL UNIQUE,
                 request_hash BLOB NOT NULL
             );
             CREATE INDEX IF NOT EXISTS memory_records_owner_scope
                 ON memory_records(owner_id, scope_kind, lifecycle);
             CREATE TABLE IF NOT EXISTS memory_access_grants (
                 subject_id TEXT NOT NULL,
                 owner_id TEXT NOT NULL,
                 scope_kind TEXT NOT NULL,
                 can_read INTEGER NOT NULL CHECK (can_read IN (0, 1)),
                 can_write INTEGER NOT NULL CHECK (can_write IN (0, 1)),
                 expires_at_ms INTEGER,
                 revision INTEGER NOT NULL,
                 updated_at_ms INTEGER NOT NULL,
                 revoked_at_ms INTEGER,
                 PRIMARY KEY(subject_id, owner_id, scope_kind)
             );
             CREATE TABLE IF NOT EXISTS memory_index_state (
                 index_name TEXT PRIMARY KEY NOT NULL,
                 generation INTEGER NOT NULL,
                 dirty_generation INTEGER NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );
             INSERT OR IGNORE INTO memory_index_state
                 (index_name, generation, dirty_generation, updated_at_ms)
             VALUES ('memory_fts', 0, 0, 0);
             CREATE TABLE IF NOT EXISTS memory_index_dirty (
                 memory_id TEXT PRIMARY KEY NOT NULL,
                 generation INTEGER NOT NULL,
                 operation TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS memory_revisions (
                 memory_id TEXT NOT NULL REFERENCES memory_records(memory_id),
                 revision INTEGER NOT NULL,
                 content_hash BLOB NOT NULL,
                 content TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL,
                 request_id TEXT NOT NULL UNIQUE,
                 PRIMARY KEY(memory_id, revision)
             );
             CREATE TABLE IF NOT EXISTS memory_events (
                 event_id TEXT PRIMARY KEY NOT NULL,
                 memory_id TEXT NOT NULL REFERENCES memory_records(memory_id),
                 event_type TEXT NOT NULL,
                 revision INTEGER NOT NULL,
                 request_id TEXT NOT NULL UNIQUE,
                 request_hash BLOB NOT NULL,
                 content_hash BLOB,
                 occurred_at_ms INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS memory_nudge_provenance (
                 memory_id TEXT PRIMARY KEY NOT NULL REFERENCES memory_records(memory_id),
                 source_session_id TEXT NOT NULL,
                 nudge_id TEXT NOT NULL,
                 nudge_hash BLOB NOT NULL,
                 candidate_hash BLOB NOT NULL,
                 relevance_score_micros INTEGER NOT NULL CHECK (relevance_score_micros BETWEEN 0 AND 1000000)
             );
             CREATE INDEX IF NOT EXISTS memory_nudge_provenance_source
                 ON memory_nudge_provenance(source_session_id);
             CREATE TABLE IF NOT EXISTS memory_file_relations (
                 relation_id TEXT PRIMARY KEY NOT NULL,
                 memory_id TEXT NOT NULL REFERENCES memory_records(memory_id) ON DELETE CASCADE,
                 owner_id TEXT NOT NULL,
                 scope_kind TEXT NOT NULL,
                 project_id TEXT NOT NULL CHECK (length(project_id) BETWEEN 1 AND 256),
                 relative_path TEXT NOT NULL CHECK (length(relative_path) BETWEEN 1 AND 4096),
                 source_revision TEXT NOT NULL CHECK (length(source_revision) BETWEEN 1 AND 256),
                 source_content_hash BLOB NOT NULL CHECK (length(source_content_hash) = 32),
                 memory_revision INTEGER NOT NULL CHECK (memory_revision > 0),
                 memory_content_hash BLOB NOT NULL CHECK (length(memory_content_hash) = 32),
                 created_at_ms INTEGER NOT NULL CHECK (created_at_ms > 0),
                 UNIQUE(memory_id, owner_id, scope_kind, project_id, relative_path)
             );
             CREATE INDEX IF NOT EXISTS memory_file_relations_owner_target
                 ON memory_file_relations(owner_id, scope_kind, project_id, relative_path);
            CREATE INDEX IF NOT EXISTS memory_file_relations_owner_target_keyset
                 ON memory_file_relations(
                    owner_id, scope_kind, project_id, relative_path, created_at_ms,
                    length(relation_id), relation_id
                 );
             CREATE INDEX IF NOT EXISTS memory_file_relations_current_context
                 ON memory_file_relations(
                     owner_id, scope_kind, project_id, relative_path,
                     source_content_hash, created_at_ms, relation_id
                 );
             CREATE VIRTUAL TABLE IF NOT EXISTS memory_records_fts
                 USING fts5(memory_id UNINDEXED, owner_id UNINDEXED, scope_kind UNINDEXED, content);
             CREATE TABLE IF NOT EXISTS memory_reflections (
                 memory_id TEXT NOT NULL REFERENCES memory_records(memory_id) ON DELETE CASCADE,
                 owner_id TEXT NOT NULL,
                 scope_kind TEXT NOT NULL,
                 supporting_count INTEGER NOT NULL DEFAULT 0 CHECK (supporting_count >= 0),
                 contradicting_count INTEGER NOT NULL DEFAULT 0 CHECK (contradicting_count >= 0),
                 last_reflected_at_ms INTEGER NOT NULL CHECK (last_reflected_at_ms > 0),
                 code_fingerprint_hex TEXT,
                 PRIMARY KEY(memory_id, owner_id, scope_kind)
             );
             CREATE TABLE IF NOT EXISTS hypergraph_nodes (
                 node_id TEXT PRIMARY KEY NOT NULL,
                 label TEXT NOT NULL,
                 summary TEXT NOT NULL DEFAULT '',
                 kind TEXT NOT NULL,
                 source_file TEXT,
                 ast_fingerprint INTEGER NOT NULL DEFAULT 0,
                 lifecycle_rank INTEGER NOT NULL DEFAULT 1,
                 is_synthetic INTEGER NOT NULL DEFAULT 0,
                 community_id INTEGER,
                 created_at_ms INTEGER NOT NULL DEFAULT 1,
                 code_fingerprint INTEGER,
                 embedding BLOB
             );
             CREATE INDEX IF NOT EXISTS hypergraph_nodes_source_file_idx
                 ON hypergraph_nodes(source_file);
             CREATE TABLE IF NOT EXISTS hypergraph_edges (
                 hyperedge_id TEXT PRIMARY KEY NOT NULL,
                 relation TEXT NOT NULL,
                 sources_json TEXT NOT NULL,
                 targets_json TEXT NOT NULL,
                 provenance TEXT NOT NULL,
                 confidence REAL NOT NULL,
                 weight REAL NOT NULL,
                 valid_from_ms INTEGER NOT NULL DEFAULT 1,
                 invalidated_at_ms INTEGER,
                 code_fingerprint INTEGER
             );
             CREATE TABLE IF NOT EXISTS hypergraph_edge_targets (
                 target_id TEXT NOT NULL,
                 hyperedge_id TEXT NOT NULL,
                 PRIMARY KEY(target_id, hyperedge_id)
             );
             CREATE INDEX IF NOT EXISTS hypergraph_edge_targets_edge_idx
                 ON hypergraph_edge_targets(hyperedge_id);
             CREATE TABLE IF NOT EXISTS hypergraph_edge_extra_sources (
                 source_id TEXT NOT NULL,
                 hyperedge_id TEXT NOT NULL,
                 PRIMARY KEY(source_id, hyperedge_id)
             );
             CREATE INDEX IF NOT EXISTS hypergraph_edge_extra_sources_edge_idx
                 ON hypergraph_edge_extra_sources(hyperedge_id);
             CREATE TABLE IF NOT EXISTS hypergraph_file_manifest (
                 relative_path TEXT PRIMARY KEY NOT NULL,
                 mtime_ns INTEGER NOT NULL,
                 size_bytes INTEGER NOT NULL,
                 blake3_hex TEXT NOT NULL,
                 extractor_ver INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS hypergraph_communities (
                 community_id INTEGER PRIMARY KEY NOT NULL,
                 node_ids_json TEXT NOT NULL,
                 internal_cohesion REAL NOT NULL,
                 conductance REAL NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS hypergraph_reflections (
                 node_id TEXT PRIMARY KEY NOT NULL,
                 supporting_outcomes INTEGER NOT NULL DEFAULT 0,
                 contradicting_outcomes INTEGER NOT NULL DEFAULT 0,
                 last_reflected_at_ms INTEGER NOT NULL DEFAULT 1,
                 recorded_code_fingerprint INTEGER
             );
             CREATE TABLE IF NOT EXISTS hypergraph_dead_ends (
                 query_hash INTEGER NOT NULL,
                 node_id TEXT NOT NULL,
                 observed_at_ms INTEGER NOT NULL DEFAULT 1,
                 PRIMARY KEY(query_hash, node_id)
             );
             CREATE INDEX IF NOT EXISTS hypergraph_dead_ends_node_idx
                 ON hypergraph_dead_ends(node_id);
             ",
        )?;
        ensure_column(&connection, "memory_records", "validation_basis TEXT")?;
        ensure_column(&connection, "memory_records", "validation_reason TEXT")?;
        ensure_column(
            &connection,
            "memory_records",
            "memory_kind TEXT NOT NULL DEFAULT 'SEMANTIC_FACT'",
        )?;
        ensure_column(&connection, "hypergraph_edges", "source_file TEXT")?;
        connection.execute_batch(
            "CREATE INDEX IF NOT EXISTS hypergraph_edges_source_file_idx
                 ON hypergraph_edges(source_file);",
        )?;
        let has_edges = connection
            .query_row("SELECT 1 FROM hypergraph_edges LIMIT 1", [], |_| Ok(()))
            .optional()?
            .is_some();
        let has_edge_targets = connection
            .query_row("SELECT 1 FROM hypergraph_edge_targets LIMIT 1", [], |_| {
                Ok(())
            })
            .optional()?
            .is_some();
        let extra_sources_migrated = connection
            .query_row(
                "SELECT 1 FROM memory_index_state WHERE index_name = 'hypergraph_edge_extra_sources' LIMIT 1",
                [],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        if (has_edges && !has_edge_targets) || !extra_sources_migrated {
            let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let tx_has_edges = tx
                .query_row("SELECT 1 FROM hypergraph_edges LIMIT 1", [], |_| Ok(()))
                .optional()?
                .is_some();
            let tx_has_targets = tx
                .query_row("SELECT 1 FROM hypergraph_edge_targets LIMIT 1", [], |_| {
                    Ok(())
                })
                .optional()?
                .is_some();
            let tx_extra_migrated = tx
                .query_row(
                    "SELECT 1 FROM memory_index_state WHERE index_name = 'hypergraph_edge_extra_sources' LIMIT 1",
                    [],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            let need_targets = tx_has_edges && !tx_has_targets;
            let need_extra = tx_has_edges && !tx_extra_migrated;
            if need_targets || need_extra {
                let mut target_pairs: Vec<(String, String)> = Vec::new();
                let mut extra_source_pairs: Vec<(String, String)> = Vec::new();
                {
                    let mut stmt = tx.prepare(
                        "SELECT hyperedge_id, sources_json, targets_json, source_file FROM hypergraph_edges",
                    )?;
                    let mut rows = stmt.query([])?;
                    while let Some(row) = rows.next()? {
                        let eid: String = row.get(0)?;
                        if need_targets {
                            let tgts_json: String = row.get(2)?;
                            if let Ok(tgts) = serde_json::from_str::<Vec<u128>>(&tgts_json) {
                                for t in tgts {
                                    target_pairs.push((t.to_string(), eid.clone()));
                                }
                            }
                        }
                        if need_extra {
                            let srcs_json: String = row.get(1)?;
                            let owner_sf: Option<String> = row.get(3)?;
                            if let Ok(srcs) = serde_json::from_str::<Vec<u128>>(&srcs_json) {
                                let start_idx = usize::from(owner_sf.is_some());
                                for s in srcs.into_iter().skip(start_idx) {
                                    extra_source_pairs.push((s.to_string(), eid.clone()));
                                }
                            }
                        }
                    }
                }
                if !target_pairs.is_empty() {
                    let mut ins = tx.prepare_cached(
                        "INSERT OR IGNORE INTO hypergraph_edge_targets (target_id, hyperedge_id)
                         VALUES (?1, ?2)",
                    )?;
                    for (tid, eid) in target_pairs {
                        ins.execute(params![tid, eid])?;
                    }
                }
                if !extra_source_pairs.is_empty() {
                    let mut ins_src = tx.prepare_cached(
                        "INSERT OR IGNORE INTO hypergraph_edge_extra_sources (source_id, hyperedge_id)
                         VALUES (?1, ?2)",
                    )?;
                    for (sid, eid) in extra_source_pairs {
                        ins_src.execute(params![sid, eid])?;
                    }
                }
            }
            if !tx_extra_migrated {
                tx.execute(
                    "INSERT OR IGNORE INTO memory_index_state
                        (index_name, generation, dirty_generation, updated_at_ms)
                     VALUES ('hypergraph_edge_extra_sources', 1, 0, 0)",
                    [],
                )?;
            }
            tx.commit()?;
        }
        let mut repository = Self { connection };
        repository.rebuild_pending_indexes()?;
        Ok(repository)
    }

    /// Create a consistent SQLite backup through the online backup API. The
    /// caller supplies an unused destination; no live WAL file is copied.
    pub fn backup_to(&self, destination: impl AsRef<Path>) -> Result<(), MemoryRepositoryError> {
        let destination = destination.as_ref();
        if destination.exists() {
            return Err(MemoryRepositoryError::Conflict(
                "backup destination already exists",
            ));
        }
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| MemoryRepositoryError::Io(error.to_string()))?;
        }
        let staging = destination.with_extension("staging");
        if staging.exists() {
            return Err(MemoryRepositoryError::Conflict(
                "backup staging destination already exists",
            ));
        }
        let mut backup_connection = Connection::open(&staging)?;
        {
            let backup = Backup::new(&self.connection, &mut backup_connection)?;
            backup.run_to_completion(64, Duration::from_millis(1), None)?;
        }
        let integrity: String =
            backup_connection.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        if integrity != "ok" {
            let _ = fs::remove_file(&staging);
            return Err(MemoryRepositoryError::Conflict(
                "backup integrity check failed",
            ));
        }
        drop(backup_connection);
        fs::rename(&staging, destination)
            .map_err(|error| MemoryRepositoryError::Io(error.to_string()))
    }

    /// Create an integrity-checked backup and write a sibling `CHECKPOINT_REQUIRED`
    /// wipe-guard sentinel recording the verified backup digest and live record floor.
    pub fn backup_with_checkpoint_guard(
        &self,
        destination: impl AsRef<Path>,
        guard_path: impl AsRef<Path>,
    ) -> Result<String, MemoryRepositoryError> {
        let dest = destination.as_ref();
        self.backup_to(dest)?;
        let bytes = fs::read(dest).map_err(|e| MemoryRepositoryError::Io(e.to_string()))?;
        let digest = blake3::hash(&bytes).to_hex().to_string();
        let node_count: i64 =
            self.connection
                .query_row("SELECT COUNT(*) FROM hypergraph_nodes", [], |r| r.get(0))?;
        let mem_count: i64 =
            self.connection
                .query_row("SELECT COUNT(*) FROM memory_records", [], |r| r.get(0))?;
        let guard_payload = serde_json::json!({
            "schema": "aegis-checkpoint-guard-v1",
            "status": "CHECKPOINT_REQUIRED",
            "backup_digest": digest,
            "hypergraph_nodes": node_count,
            "memory_records": mem_count,
        });
        let guard = guard_path.as_ref();
        if let Some(parent) = guard.parent() {
            fs::create_dir_all(parent).map_err(|e| MemoryRepositoryError::Io(e.to_string()))?;
        }
        let tmp = guard.with_extension("guard.tmp");
        fs::write(&tmp, guard_payload.to_string())
            .map_err(|e| MemoryRepositoryError::Io(e.to_string()))?;
        fs::rename(&tmp, guard).map_err(|e| MemoryRepositoryError::Io(e.to_string()))?;
        Ok(digest)
    }

    /// Fail closed with `CHECKPOINT_REQUIRED` if the primary DB reset to empty while
    /// a verified non-empty recovery checkpoint sentinel exists.
    pub fn verify_checkpoint_wipe_guard(
        &self,
        guard_path: impl AsRef<Path>,
    ) -> Result<(), MemoryRepositoryError> {
        let guard = guard_path.as_ref();
        if !guard.is_file() {
            return Ok(());
        }
        let raw =
            fs::read_to_string(guard).map_err(|e| MemoryRepositoryError::Io(e.to_string()))?;
        let parsed: serde_json::Value = serde_json::from_str(&raw)
            .map_err(|_| MemoryRepositoryError::Conflict("CHECKPOINT_REQUIRED:corrupt_guard"))?;
        let prev_nodes = parsed
            .get("hypergraph_nodes")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        let prev_mems = parsed
            .get("memory_records")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        let curr_nodes: i64 =
            self.connection
                .query_row("SELECT COUNT(*) FROM hypergraph_nodes", [], |r| r.get(0))?;
        let curr_mems: i64 =
            self.connection
                .query_row("SELECT COUNT(*) FROM memory_records", [], |r| r.get(0))?;
        if (prev_nodes > 0 && curr_nodes == 0) || (prev_mems > 0 && curr_mems == 0) {
            return Err(MemoryRepositoryError::Conflict(
                "CHECKPOINT_REQUIRED:primary_store_wiped_while_checkpoint_exists",
            ));
        }
        Ok(())
    }

    pub fn save_hypergraph_state(
        &mut self,
        graph: &crate::memory::hypergraph::MemoryHypergraph,
        manifest: &std::collections::BTreeMap<
            String,
            crate::memory::ast_extract::FileManifestEntry,
        >,
    ) -> Result<(), MemoryRepositoryError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM hypergraph_nodes", [])?;
        tx.execute("DELETE FROM hypergraph_edge_targets", [])?;
        tx.execute("DELETE FROM hypergraph_edge_extra_sources", [])?;
        tx.execute("DELETE FROM hypergraph_edges", [])?;
        tx.execute("DELETE FROM hypergraph_file_manifest", [])?;
        tx.execute("DELETE FROM hypergraph_reflections", [])?;
        tx.execute("DELETE FROM hypergraph_dead_ends", [])?;
        {
            let mut node_stmt = tx.prepare_cached(
                "INSERT INTO hypergraph_nodes
                    (node_id, label, summary, kind, source_file, ast_fingerprint, lifecycle_rank,
                     is_synthetic, community_id, created_at_ms, code_fingerprint, embedding)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )?;
            for node in graph.nodes().values() {
                let emb_bytes: Option<Vec<u8>> = node
                    .quantized_embedding
                    .as_ref()
                    .map(|v| v.iter().map(|&b| b as u8).collect());
                node_stmt.execute(params![
                    node.node_id.to_string(),
                    node.label,
                    node.summary,
                    node.kind.as_str(),
                    node.normalized_source_file(),
                    node.ast_fingerprint as i64,
                    i64::from(node.lifecycle_rank),
                    i64::from(node.is_synthetic),
                    node.community_id.map(i64::from),
                    node.created_at_ms as i64,
                    node.code_fingerprint.map(|v| v as i64),
                    emb_bytes,
                ])?;
            }
        }
        {
            let mut edge_stmt = tx.prepare_cached(
                "INSERT INTO hypergraph_edges
                    (hyperedge_id, relation, sources_json, targets_json, provenance,
                     confidence, weight, valid_from_ms, invalidated_at_ms, code_fingerprint, source_file)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )?;
            let mut target_stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO hypergraph_edge_targets (target_id, hyperedge_id)
                 VALUES (?1, ?2)",
            )?;
            let mut extra_src_stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO hypergraph_edge_extra_sources (source_id, hyperedge_id)
                 VALUES (?1, ?2)",
            )?;
            for edge in graph.hyperedges().values() {
                let eid_str = edge.hyperedge_id.to_string();
                let srcs = serde_json::to_string(&edge.sources)
                    .map_err(|_| MemoryRepositoryError::InvalidInput("invalid sources"))?;
                let tgts = serde_json::to_string(&edge.targets)
                    .map_err(|_| MemoryRepositoryError::InvalidInput("invalid targets"))?;
                let prov = serde_json::to_string(&edge.provenance)
                    .map_err(|_| MemoryRepositoryError::InvalidInput("invalid provenance"))?;
                let owner_sf = edge
                    .sources
                    .first()
                    .and_then(|sid| graph.get_node(*sid))
                    .and_then(crate::memory::hypergraph::HyperNode::normalized_source_file);
                let has_owner_sf = owner_sf.is_some();
                edge_stmt.execute(params![
                    &eid_str,
                    edge.relation,
                    srcs,
                    tgts,
                    prov.trim_matches('"'),
                    f64::from(edge.confidence),
                    f64::from(edge.weight),
                    edge.valid_from_ms as i64,
                    edge.invalidated_at_ms.map(|v| v as i64),
                    edge.code_fingerprint.map(|v| v as i64),
                    owner_sf,
                ])?;
                for &target_id in &edge.targets {
                    target_stmt.execute(params![target_id.to_string(), &eid_str])?;
                }
                let extra_start = usize::from(has_owner_sf);
                for &src_id in edge.sources.iter().skip(extra_start) {
                    extra_src_stmt.execute(params![src_id.to_string(), &eid_str])?;
                }
            }
        }
        {
            let mut man_stmt = tx.prepare_cached(
                "INSERT INTO hypergraph_file_manifest
                    (relative_path, mtime_ns, size_bytes, blake3_hex, extractor_ver)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for entry in manifest.values() {
                man_stmt.execute(params![
                    entry.relative_path,
                    entry.mtime_ns as i64,
                    entry.size_bytes as i64,
                    entry.blake3_hex,
                    i64::from(entry.extractor_ver),
                ])?;
            }
        }
        {
            let mut ref_stmt = tx.prepare_cached(
                "INSERT INTO hypergraph_reflections
                    (node_id, supporting_outcomes, contradicting_outcomes, last_reflected_at_ms, recorded_code_fingerprint)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for (&nid, rec) in graph.reflect_records() {
                ref_stmt.execute(params![
                    nid.to_string(),
                    i64::from(rec.supporting_outcomes),
                    i64::from(rec.contradicting_outcomes),
                    rec.last_reflected_at_ms as i64,
                    rec.recorded_code_fingerprint.map(|v| v as i64),
                ])?;
            }
        }
        {
            let mut de_stmt = tx.prepare_cached(
                "INSERT INTO hypergraph_dead_ends (query_hash, node_id, observed_at_ms)
                 VALUES (?1, ?2, ?3)",
            )?;
            for (&(qh, nid), &ts) in graph.dead_ends() {
                de_stmt.execute(params![qh as i64, nid.to_string(), ts as i64])?;
            }
        }
        tx.commit()?;
        let _ = self
            .connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        Ok(())
    }

    /// Persist ONLY changed and removed files in O(delta) SQLite operations instead of
    /// wiping and rewriting the entire hypergraph table on every 1-file workspace save.
    pub fn save_hypergraph_incremental(
        &mut self,
        changed_files: &[String],
        removed_files: &[String],
        graph: &crate::memory::hypergraph::MemoryHypergraph,
        manifest: &std::collections::BTreeMap<
            String,
            crate::memory::ast_extract::FileManifestEntry,
        >,
    ) -> Result<(), MemoryRepositoryError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut has_extra_sources = tx
            .query_row(
                "SELECT 1 FROM hypergraph_edge_extra_sources LIMIT 1",
                [],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        let mut prior_node_ids: std::collections::HashSet<u128> = std::collections::HashSet::new();
        if !removed_files.is_empty() {
            let mut sel_old =
                tx.prepare_cached("SELECT node_id FROM hypergraph_nodes WHERE source_file = ?1")?;
            let mut del_nodes =
                tx.prepare_cached("DELETE FROM hypergraph_nodes WHERE source_file = ?1")?;
            let mut del_edge_targets = tx.prepare_cached(
                "DELETE FROM hypergraph_edge_targets
                 WHERE hyperedge_id IN (SELECT hyperedge_id FROM hypergraph_edges WHERE source_file = ?1)",
            )?;
            let mut del_edge_extra_sources = tx.prepare_cached(
                "DELETE FROM hypergraph_edge_extra_sources
                 WHERE hyperedge_id IN (SELECT hyperedge_id FROM hypergraph_edges WHERE source_file = ?1)",
            )?;
            let mut del_edges =
                tx.prepare_cached("DELETE FROM hypergraph_edges WHERE source_file = ?1")?;
            let mut del_man =
                tx.prepare_cached("DELETE FROM hypergraph_file_manifest WHERE relative_path = ?1")?;
            for rf in removed_files {
                let norm = crate::memory::hypergraph::normalize_repo_relative_path(rf);
                {
                    let mut rows = sel_old.query(params![&norm])?;
                    while let Some(row) = rows.next()? {
                        if let Ok(id_str) = row.get::<_, String>(0)
                            && let Ok(nid) = id_str.parse::<u128>()
                        {
                            prior_node_ids.insert(nid);
                        }
                    }
                }
                del_nodes.execute(params![&norm])?;
                del_edge_targets.execute(params![&norm])?;
                if has_extra_sources {
                    del_edge_extra_sources.execute(params![&norm])?;
                }
                del_edges.execute(params![&norm])?;
                del_man.execute(params![&norm])?;
            }
        }
        let mut surviving_changed_ids: std::collections::HashSet<u128> =
            std::collections::HashSet::new();
        if !changed_files.is_empty() {
            let changed_set: std::collections::HashSet<String> = changed_files
                .iter()
                .map(|f| crate::memory::hypergraph::normalize_repo_relative_path(f))
                .collect();
            let mut changed_node_ids: std::collections::HashSet<u128> =
                std::collections::HashSet::new();
            {
                struct ExistingNodeRow {
                    label: String,
                    summary: String,
                    kind: String,
                    source_file: Option<String>,
                    ast_fingerprint: i64,
                    lifecycle_rank: i64,
                    is_synthetic: i64,
                    community_id: Option<i64>,
                    code_fingerprint: Option<i64>,
                    embedding: Option<Vec<u8>>,
                }
                let mut existing_nodes: std::collections::HashMap<u128, ExistingNodeRow> =
                    std::collections::HashMap::new();
                {
                    let mut sel_nodes = tx.prepare_cached(
                        "SELECT node_id, label, summary, kind, source_file, ast_fingerprint,
                                lifecycle_rank, is_synthetic, community_id, code_fingerprint, embedding
                         FROM hypergraph_nodes WHERE source_file = ?1",
                    )?;
                    for sf in &changed_set {
                        let mut rows = sel_nodes.query(params![sf])?;
                        while let Some(row) = rows.next()? {
                            if let Ok(id_str) = row.get::<_, String>(0)
                                && let Ok(nid) = id_str.parse::<u128>()
                            {
                                prior_node_ids.insert(nid);
                                existing_nodes.insert(
                                    nid,
                                    ExistingNodeRow {
                                        label: row.get(1)?,
                                        summary: row.get(2)?,
                                        kind: row.get(3)?,
                                        source_file: row.get(4)?,
                                        ast_fingerprint: row.get(5)?,
                                        lifecycle_rank: row.get(6)?,
                                        is_synthetic: row.get(7)?,
                                        community_id: row.get(8)?,
                                        code_fingerprint: row.get(9)?,
                                        embedding: row.get(10)?,
                                    },
                                );
                            }
                        }
                    }
                }
                let mut ins_node_stmt = tx.prepare_cached(
                    "INSERT OR REPLACE INTO hypergraph_nodes
                        (node_id, label, summary, kind, source_file, ast_fingerprint, lifecycle_rank,
                         is_synthetic, community_id, created_at_ms, code_fingerprint, embedding)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                )?;
                let mut upd_node_stmt = tx.prepare_cached(
                    "UPDATE hypergraph_nodes
                     SET label = ?2, summary = ?3, kind = ?4, ast_fingerprint = ?5,
                         lifecycle_rank = ?6, is_synthetic = ?7, community_id = ?8,
                         created_at_ms = ?9, code_fingerprint = ?10, embedding = ?11
                     WHERE node_id = ?1",
                )?;
                let mut upsert_node = |node: &crate::memory::hypergraph::HyperNode,
                                       sf: &str|
                 -> Result<(), MemoryRepositoryError> {
                    changed_node_ids.insert(node.node_id);
                    surviving_changed_ids.insert(node.node_id);
                    let emb_bytes: Option<Vec<u8>> = node
                        .quantized_embedding
                        .as_ref()
                        .map(|v| v.iter().map(|&b| b as u8).collect());
                    let ast_fp = node.ast_fingerprint as i64;
                    let lc = i64::from(node.lifecycle_rank);
                    let synth = i64::from(node.is_synthetic);
                    let comm = node.community_id.map(i64::from);
                    let cfp = node.code_fingerprint.map(|v| v as i64);
                    let kind_str = node.kind.as_str();
                    if let Some(old) = existing_nodes.remove(&node.node_id) {
                        let same_file = old.source_file.as_deref() == Some(sf);
                        if same_file
                            && old.label == node.label
                            && old.summary == node.summary
                            && old.kind == kind_str
                            && old.ast_fingerprint == ast_fp
                            && old.lifecycle_rank == lc
                            && old.is_synthetic == synth
                            && old.community_id == comm
                            && old.code_fingerprint == cfp
                            && old.embedding == emb_bytes
                        {
                            return Ok(());
                        }
                        if same_file {
                            upd_node_stmt.execute(params![
                                node.node_id.to_string(),
                                node.label,
                                node.summary,
                                kind_str,
                                ast_fp,
                                lc,
                                synth,
                                comm,
                                node.created_at_ms as i64,
                                cfp,
                                emb_bytes,
                            ])?;
                        } else {
                            ins_node_stmt.execute(params![
                                node.node_id.to_string(),
                                node.label,
                                node.summary,
                                kind_str,
                                Some(sf),
                                ast_fp,
                                lc,
                                synth,
                                comm,
                                node.created_at_ms as i64,
                                cfp,
                                emb_bytes,
                            ])?;
                        }
                    } else {
                        ins_node_stmt.execute(params![
                            node.node_id.to_string(),
                            node.label,
                            node.summary,
                            kind_str,
                            Some(sf),
                            ast_fp,
                            lc,
                            synth,
                            comm,
                            node.created_at_ms as i64,
                            cfp,
                            emb_bytes,
                        ])?;
                    }
                    Ok(())
                };
                if graph.has_indexes() {
                    for sf in &changed_set {
                        if let Some(nids) = graph.node_ids_for_file(sf) {
                            for &nid in nids {
                                if let Some(node) = graph.get_node(nid) {
                                    upsert_node(node, sf)?;
                                }
                            }
                        }
                    }
                } else {
                    for node in graph.nodes().values() {
                        let Some(sf) = node.normalized_source_file() else {
                            continue;
                        };
                        if !changed_set.contains(&sf) {
                            continue;
                        }
                        upsert_node(node, &sf)?;
                    }
                }
                if !existing_nodes.is_empty() {
                    let mut del_node_by_id =
                        tx.prepare_cached("DELETE FROM hypergraph_nodes WHERE node_id = ?1")?;
                    for deleted_nid in existing_nodes.into_keys() {
                        del_node_by_id.execute(params![deleted_nid.to_string()])?;
                    }
                }
            }
            {
                struct ExistingEdgeRow {
                    eid_str: String,
                    relation: String,
                    sources_json: String,
                    targets_json: String,
                    provenance: String,
                    confidence: f64,
                    weight: f64,
                    invalidated_at_ms: Option<i64>,
                    code_fingerprint: Option<i64>,
                    source_file: Option<String>,
                }
                let mut existing_edges: std::collections::HashMap<u128, ExistingEdgeRow> =
                    std::collections::HashMap::new();
                {
                    let mut sel_edges = tx.prepare_cached(
                        "SELECT hyperedge_id, relation, sources_json, targets_json, provenance,
                                confidence, weight, invalidated_at_ms, code_fingerprint, source_file
                         FROM hypergraph_edges WHERE source_file = ?1",
                    )?;
                    for sf in &changed_set {
                        let mut rows = sel_edges.query(params![sf])?;
                        while let Some(row) = rows.next()? {
                            let eid_str: String = row.get(0)?;
                            if let Ok(eid) = eid_str.parse::<u128>() {
                                existing_edges.insert(
                                    eid,
                                    ExistingEdgeRow {
                                        eid_str,
                                        relation: row.get(1)?,
                                        sources_json: row.get(2)?,
                                        targets_json: row.get(3)?,
                                        provenance: row.get(4)?,
                                        confidence: row.get(5)?,
                                        weight: row.get(6)?,
                                        invalidated_at_ms: row.get(7)?,
                                        code_fingerprint: row.get(8)?,
                                        source_file: row.get(9)?,
                                    },
                                );
                            }
                        }
                    }
                }
                let mut edge_stmt = tx.prepare_cached(
                    "INSERT OR REPLACE INTO hypergraph_edges
                        (hyperedge_id, relation, sources_json, targets_json, provenance,
                         confidence, weight, valid_from_ms, invalidated_at_ms, code_fingerprint, source_file)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                )?;
                let mut del_targets_by_eid = tx.prepare_cached(
                    "DELETE FROM hypergraph_edge_targets WHERE hyperedge_id = ?1",
                )?;
                let mut ins_target = tx.prepare_cached(
                    "INSERT OR IGNORE INTO hypergraph_edge_targets (target_id, hyperedge_id)
                     VALUES (?1, ?2)",
                )?;
                let mut del_extra_sources_by_eid = tx.prepare_cached(
                    "DELETE FROM hypergraph_edge_extra_sources WHERE hyperedge_id = ?1",
                )?;
                let mut ins_extra_source = tx.prepare_cached(
                    "INSERT OR IGNORE INTO hypergraph_edge_extra_sources (source_id, hyperedge_id)
                     VALUES (?1, ?2)",
                )?;
                let mut upsert_edge =
                    |edge: &crate::memory::hypergraph::HyperEdge| -> Result<(), MemoryRepositoryError> {
                        let srcs = serde_json::to_string(&edge.sources)
                            .map_err(|_| MemoryRepositoryError::InvalidInput("invalid sources"))?;
                        let tgts = serde_json::to_string(&edge.targets)
                            .map_err(|_| MemoryRepositoryError::InvalidInput("invalid targets"))?;
                        let prov_json = serde_json::to_string(&edge.provenance)
                            .map_err(|_| MemoryRepositoryError::InvalidInput("invalid provenance"))?;
                        let prov_str = prov_json.trim_matches('"');
                        let conf = f64::from(edge.confidence);
                        let wt = f64::from(edge.weight);
                        let inv = edge.invalidated_at_ms.map(|v| v as i64);
                        let cfp = edge.code_fingerprint.map(|v| v as i64);
                        let owner_sf = edge
                            .sources
                            .first()
                            .and_then(|sid| graph.get_node(*sid))
                            .and_then(crate::memory::hypergraph::HyperNode::normalized_source_file);
                        let has_owner_sf = owner_sf.is_some();
                        let (eid_str, targets_changed, sources_changed) =
                            if let Some(old) = existing_edges.remove(&edge.hyperedge_id) {
                                if old.relation == edge.relation
                                    && old.sources_json == srcs
                                    && old.targets_json == tgts
                                    && old.provenance == prov_str
                                    && old.confidence.to_bits() == conf.to_bits()
                                    && old.weight.to_bits() == wt.to_bits()
                                    && old.invalidated_at_ms == inv
                                    && old.code_fingerprint == cfp
                                    && old.source_file == owner_sf
                                {
                                    return Ok(());
                                }
                                let t_changed = old.targets_json != tgts;
                                let s_changed =
                                    old.sources_json != srcs || old.source_file != owner_sf;
                                (old.eid_str, t_changed, s_changed)
                            } else {
                                (edge.hyperedge_id.to_string(), true, true)
                            };
                        edge_stmt.execute(params![
                            &eid_str,
                            edge.relation,
                            srcs,
                            tgts,
                            prov_str,
                            conf,
                            wt,
                            edge.valid_from_ms as i64,
                            inv,
                            cfp,
                            owner_sf,
                        ])?;
                        if targets_changed {
                            del_targets_by_eid.execute(params![&eid_str])?;
                            for &target_id in &edge.targets {
                                ins_target.execute(params![target_id.to_string(), &eid_str])?;
                            }
                        }
                        if sources_changed {
                            if has_extra_sources {
                                del_extra_sources_by_eid.execute(params![&eid_str])?;
                            }
                            let extra_start = usize::from(has_owner_sf);
                            for &src_id in edge.sources.iter().skip(extra_start) {
                                ins_extra_source.execute(params![src_id.to_string(), &eid_str])?;
                                has_extra_sources = true;
                            }
                        }
                        Ok(())
                    };
                if let Some(edge_ids) = graph.outgoing_edge_ids_for_nodes(&changed_node_ids) {
                    for eid in edge_ids {
                        if let Some(edge) = graph.get_hyperedge(eid) {
                            upsert_edge(edge)?;
                        }
                    }
                } else {
                    for edge in graph.hyperedges().values() {
                        if !edge.sources.iter().any(|s| changed_node_ids.contains(s)) {
                            continue;
                        }
                        upsert_edge(edge)?;
                    }
                }
                if !existing_edges.is_empty() {
                    let mut del_edge_by_id =
                        tx.prepare_cached("DELETE FROM hypergraph_edges WHERE hyperedge_id = ?1")?;
                    for removed in existing_edges.into_values() {
                        del_targets_by_eid.execute(params![&removed.eid_str])?;
                        if has_extra_sources {
                            del_extra_sources_by_eid.execute(params![&removed.eid_str])?;
                        }
                        del_edge_by_id.execute(params![&removed.eid_str])?;
                    }
                }
            }
            {
                let mut man_stmt = tx.prepare_cached(
                    "INSERT OR REPLACE INTO hypergraph_file_manifest
                        (relative_path, mtime_ns, size_bytes, blake3_hex, extractor_ver)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )?;
                for sf in &changed_set {
                    if let Some(entry) = manifest.get(sf) {
                        man_stmt.execute(params![
                            entry.relative_path,
                            entry.mtime_ns as i64,
                            entry.size_bytes as i64,
                            entry.blake3_hex,
                            i64::from(entry.extractor_ver),
                        ])?;
                    }
                }
            }
        }
        // Scrub any dangling cross-file edges (both target-referenced and secondary-source
        // multi-source hyperedges) plus orphan reflection/dead-end rows via O(|delta|) indexed lookups.
        let mut to_remove: std::collections::HashSet<String> = std::collections::HashSet::new();
        if has_extra_sources && !prior_node_ids.is_empty() {
            let mut sel_extra = tx.prepare_cached(
                "SELECT hyperedge_id FROM hypergraph_edge_extra_sources WHERE source_id = ?1",
            )?;
            for prior_id in &prior_node_ids {
                let sid = prior_id.to_string();
                let mut rows = sel_extra.query(params![sid])?;
                while let Some(row) = rows.next()? {
                    let eid_str: String = row.get(0)?;
                    let still_live = eid_str
                        .parse::<u128>()
                        .ok()
                        .is_some_and(|eid| graph.get_hyperedge(eid).is_some());
                    if !still_live {
                        to_remove.insert(eid_str);
                    }
                }
            }
        }
        let deleted_ids: Vec<u128> = prior_node_ids
            .into_iter()
            .filter(|id| !surviving_changed_ids.contains(id))
            .collect();
        if !deleted_ids.is_empty() {
            {
                let mut sel_dangling = tx.prepare_cached(
                    "SELECT hyperedge_id FROM hypergraph_edge_targets WHERE target_id = ?1",
                )?;
                for deleted_id in &deleted_ids {
                    let tid = deleted_id.to_string();
                    let mut rows = sel_dangling.query(params![tid])?;
                    while let Some(row) = rows.next()? {
                        to_remove.insert(row.get(0)?);
                    }
                }
            }
            let has_reflections = tx
                .query_row("SELECT 1 FROM hypergraph_reflections LIMIT 1", [], |_| {
                    Ok(())
                })
                .optional()?
                .is_some();
            if has_reflections {
                let mut del_ref =
                    tx.prepare_cached("DELETE FROM hypergraph_reflections WHERE node_id = ?1")?;
                for deleted_id in &deleted_ids {
                    del_ref.execute(params![deleted_id.to_string()])?;
                }
            }
            let has_dead_ends = tx
                .query_row("SELECT 1 FROM hypergraph_dead_ends LIMIT 1", [], |_| Ok(()))
                .optional()?
                .is_some();
            if has_dead_ends {
                let mut del_de =
                    tx.prepare_cached("DELETE FROM hypergraph_dead_ends WHERE node_id = ?1")?;
                for deleted_id in &deleted_ids {
                    del_de.execute(params![deleted_id.to_string()])?;
                }
            }
        }
        if !to_remove.is_empty() {
            let mut del_targets =
                tx.prepare_cached("DELETE FROM hypergraph_edge_targets WHERE hyperedge_id = ?1")?;
            let mut del_extra = tx.prepare_cached(
                "DELETE FROM hypergraph_edge_extra_sources WHERE hyperedge_id = ?1",
            )?;
            let mut del_by_id =
                tx.prepare_cached("DELETE FROM hypergraph_edges WHERE hyperedge_id = ?1")?;
            for eid in to_remove {
                del_targets.execute(params![&eid])?;
                if has_extra_sources {
                    del_extra.execute(params![&eid])?;
                }
                del_by_id.execute(params![&eid])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn save_hypergraph_reflections(
        &mut self,
        graph: &crate::memory::hypergraph::MemoryHypergraph,
    ) -> Result<(), MemoryRepositoryError> {
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM hypergraph_reflections", [])?;
        tx.execute("DELETE FROM hypergraph_dead_ends", [])?;
        {
            let mut ref_stmt = tx.prepare_cached(
                "INSERT INTO hypergraph_reflections
                    (node_id, supporting_outcomes, contradicting_outcomes, last_reflected_at_ms, recorded_code_fingerprint)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for (&nid, rec) in graph.reflect_records() {
                ref_stmt.execute(params![
                    nid.to_string(),
                    i64::from(rec.supporting_outcomes),
                    i64::from(rec.contradicting_outcomes),
                    rec.last_reflected_at_ms as i64,
                    rec.recorded_code_fingerprint.map(|v| v as i64),
                ])?;
            }
        }
        {
            let mut de_stmt = tx.prepare_cached(
                "INSERT INTO hypergraph_dead_ends (query_hash, node_id, observed_at_ms)
                 VALUES (?1, ?2, ?3)",
            )?;
            for (&(qh, nid), &ts) in graph.dead_ends() {
                de_stmt.execute(params![qh as i64, nid.to_string(), ts as i64])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn load_hypergraph_state(
        &self,
    ) -> Result<
        (
            crate::memory::hypergraph::MemoryHypergraph,
            std::collections::BTreeMap<String, crate::memory::ast_extract::FileManifestEntry>,
        ),
        MemoryRepositoryError,
    > {
        let mut graph = crate::memory::hypergraph::MemoryHypergraph::new();
        {
            let mut stmt = self.connection.prepare(
                "SELECT node_id, label, summary, kind, source_file, ast_fingerprint,
                        lifecycle_rank, is_synthetic, community_id, created_at_ms,
                        code_fingerprint, embedding
                 FROM hypergraph_nodes",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let id_str: String = row.get(0)?;
                let node_id: u128 = id_str
                    .parse()
                    .map_err(|_| MemoryRepositoryError::InvalidInput("corrupt node_id"))?;
                let kind_str: String = row.get(3)?;
                let kind: crate::memory::hypergraph::HyperNodeKind =
                    serde_json::from_value(serde_json::Value::String(kind_str))
                        .map_err(|_| MemoryRepositoryError::Conflict("corrupt hypernode kind"))?;
                let emb_raw: Option<Vec<u8>> = row.get(11)?;
                let node = crate::memory::hypergraph::HyperNode {
                    node_id,
                    label: row.get(1)?,
                    summary: row.get(2)?,
                    kind,
                    source_file: row.get(4)?,
                    ast_fingerprint: row.get::<_, i64>(5)? as u64,
                    lifecycle_rank: (row.get::<_, i64>(6)?).clamp(0, 255) as u8,
                    is_synthetic: row.get::<_, i64>(7)? != 0,
                    community_id: row.get::<_, Option<i64>>(8)?.map(|v| v.max(0) as u32),
                    created_at_ms: (row.get::<_, i64>(9)?).max(1) as u64,
                    code_fingerprint: row.get::<_, Option<i64>>(10)?.map(|v| v as u64),
                    quantized_embedding: emb_raw
                        .map(|bytes| bytes.into_iter().map(|b| b as i8).collect()),
                };
                graph
                    .upsert_node(node)
                    .map_err(MemoryRepositoryError::Conflict)?;
            }
        }
        {
            let mut stmt = self.connection.prepare(
                "SELECT hyperedge_id, relation, sources_json, targets_json, provenance,
                        confidence, weight, valid_from_ms, invalidated_at_ms, code_fingerprint
                 FROM hypergraph_edges",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let eid_str: String = row.get(0)?;
                let hyperedge_id: u128 = eid_str
                    .parse()
                    .map_err(|_| MemoryRepositoryError::InvalidInput("corrupt hyperedge_id"))?;
                let sources: Vec<u128> = serde_json::from_str(&row.get::<_, String>(2)?)
                    .map_err(|_| MemoryRepositoryError::Conflict("corrupt hyperedge sources"))?;
                let targets: Vec<u128> = serde_json::from_str(&row.get::<_, String>(3)?)
                    .map_err(|_| MemoryRepositoryError::Conflict("corrupt hyperedge targets"))?;
                let prov_str: String = row.get(4)?;
                let provenance: crate::memory::frame::EdgeProvenance =
                    serde_json::from_value(serde_json::Value::String(prov_str)).map_err(|_| {
                        MemoryRepositoryError::Conflict("corrupt hyperedge provenance")
                    })?;
                let edge = crate::memory::hypergraph::HyperEdge {
                    hyperedge_id,
                    relation: row.get(1)?,
                    sources,
                    targets,
                    provenance,
                    confidence: row.get::<_, f64>(5)? as f32,
                    weight: row.get::<_, f64>(6)? as f32,
                    valid_from_ms: (row.get::<_, i64>(7)?).max(1) as u64,
                    invalidated_at_ms: row.get::<_, Option<i64>>(8)?.map(|v| v.max(1) as u64),
                    code_fingerprint: row.get::<_, Option<i64>>(9)?.map(|v| v as u64),
                    source_location: None,
                    source_revision: None,
                };
                graph
                    .upsert_hyperedge(edge)
                    .map_err(MemoryRepositoryError::Conflict)?;
            }
        }
        let mut manifest = std::collections::BTreeMap::new();
        {
            let mut stmt = self.connection.prepare(
                "SELECT relative_path, mtime_ns, size_bytes, blake3_hex, extractor_ver
                 FROM hypergraph_file_manifest",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let rel: String = row.get(0)?;
                manifest.insert(
                    rel.clone(),
                    crate::memory::ast_extract::FileManifestEntry {
                        relative_path: rel,
                        mtime_ns: row.get::<_, i64>(1)? as u64,
                        size_bytes: row.get::<_, i64>(2)? as u64,
                        blake3_hex: row.get(3)?,
                        extractor_ver: row.get::<_, i64>(4)?.max(0) as u32,
                    },
                );
            }
        }
        {
            let mut stmt = self.connection.prepare(
                "SELECT node_id, supporting_outcomes, contradicting_outcomes,
                        last_reflected_at_ms, recorded_code_fingerprint
                 FROM hypergraph_reflections",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let id_str: String = row.get(0)?;
                if let Ok(nid) = id_str.parse::<u128>() {
                    let _ = graph.set_reflect_record(
                        nid,
                        crate::memory::hypergraph::NodeReflectRecord {
                            supporting_outcomes: row.get::<_, i64>(1)?.max(0) as u32,
                            contradicting_outcomes: row.get::<_, i64>(2)?.max(0) as u32,
                            last_reflected_at_ms: row.get::<_, i64>(3)?.max(1) as u64,
                            recorded_code_fingerprint: row
                                .get::<_, Option<i64>>(4)?
                                .map(|v| v as u64),
                        },
                    );
                }
            }
        }
        {
            let mut stmt = self
                .connection
                .prepare("SELECT query_hash, node_id, observed_at_ms FROM hypergraph_dead_ends")?;
            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let qh = row.get::<_, i64>(0)? as u64;
                let id_str: String = row.get(1)?;
                if let Ok(nid) = id_str.parse::<u128>() {
                    let ts = row.get::<_, i64>(2)?.max(1) as u64;
                    graph.set_dead_end_raw(qh, nid, ts);
                }
            }
        }
        Ok((graph, manifest))
    }

    fn sync_index_in_transaction(
        transaction: &Transaction<'_>,
        memory_id: u128,
        observed_at_ms: Option<u64>,
    ) -> Result<(), MemoryRepositoryError> {
        let generation: i64 = transaction.query_row(
            "SELECT generation + 1 FROM memory_index_state WHERE index_name = 'memory_fts'",
            [],
            |row| row.get(0),
        )?;
        let current: Option<(String, String, String, String, Option<String>)> = transaction
            .query_row(
                "SELECT owner_id, scope_kind, lifecycle, validation, content FROM memory_records
                 WHERE memory_id = ?1",
                params![memory_id.to_string()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        transaction.execute(
            "DELETE FROM memory_records_fts WHERE memory_id = ?1",
            params![memory_id.to_string()],
        )?;
        if let Some((owner_id, scope_kind, lifecycle, validation, content)) = current {
            if matches!(lifecycle.as_str(), "CANDIDATE" | "ACTIVE")
                && matches!(validation.as_str(), "UNREVIEWED" | "ACCEPTED")
            {
                if let Some(content) = content {
                    transaction.execute(
                        "INSERT INTO memory_records_fts (memory_id, owner_id, scope_kind, content)
                         VALUES (?1, ?2, ?3, ?4)",
                        params![memory_id.to_string(), owner_id, scope_kind, content],
                    )?;
                }
            }
        }
        transaction.execute(
            "DELETE FROM memory_index_dirty WHERE memory_id = ?1",
            params![memory_id.to_string()],
        )?;
        let remaining: i64 =
            transaction.query_row("SELECT COUNT(*) FROM memory_index_dirty", [], |row| {
                row.get(0)
            })?;
        if let Some(observed_at_ms) = observed_at_ms {
            let updated_at = i64::try_from(observed_at_ms)
                .map_err(|_| MemoryRepositoryError::InvalidInput("timestamp out of range"))?;
            if remaining == 0 {
                transaction.execute(
                    "UPDATE memory_index_state
                     SET generation = ?1, dirty_generation = ?1, updated_at_ms = ?2
                     WHERE index_name = 'memory_fts'",
                    params![generation, updated_at],
                )?;
            } else {
                transaction.execute(
                    "UPDATE memory_index_state
                     SET generation = ?1, updated_at_ms = ?2
                     WHERE index_name = 'memory_fts'",
                    params![generation, updated_at],
                )?;
            }
        } else if remaining == 0 {
            transaction.execute(
                "UPDATE memory_index_state
                 SET dirty_generation = generation, updated_at_ms = updated_at_ms
                 WHERE index_name = 'memory_fts'",
                [],
            )?;
        }
        Ok(())
    }

    fn rebuild_pending_indexes(&mut self) -> Result<(), MemoryRepositoryError> {
        let pending = {
            let mut statement = self.connection.prepare(
                "SELECT memory_id FROM memory_index_dirty ORDER BY generation, memory_id",
            )?;
            statement
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?
        };
        for memory_id in pending {
            let memory_id = parse_id(memory_id)?;
            self.rebuild_memory_index(memory_id)?;
        }
        Ok(())
    }

    fn rebuild_memory_index(&mut self, memory_id: u128) -> Result<(), MemoryRepositoryError> {
        let transaction = self.connection.transaction()?;
        Self::sync_index_in_transaction(&transaction, memory_id, None)?;
        transaction.commit()?;
        Ok(())
    }

    pub fn grant_access(
        &mut self,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        can_read: bool,
        can_write: bool,
        expires_at_ms: Option<u64>,
        expected_revision: Option<u64>,
        updated_at_ms: u64,
    ) -> Result<u64, MemoryRepositoryError> {
        validate_identity(subject_id, owner_id, scope_kind, updated_at_ms)?;
        if !can_read && can_write {
            return Err(MemoryRepositoryError::InvalidInput(
                "write grant requires read grant",
            ));
        }
        if expires_at_ms.is_some_and(|expires| expires <= updated_at_ms) {
            return Err(MemoryRepositoryError::InvalidInput(
                "grant expiry must be in the future",
            ));
        }
        let expires_at_ms = expires_at_ms
            .map(|value| {
                i64::try_from(value)
                    .map_err(|_| MemoryRepositoryError::InvalidInput("grant expiry out of range"))
            })
            .transpose()?;
        let transaction = self.connection.transaction()?;
        let current: Option<(i64, i64)> = transaction
            .query_row(
                "SELECT revision, updated_at_ms FROM memory_access_grants
                 WHERE subject_id = ?1 AND owner_id = ?2 AND scope_kind = ?3",
                params![subject_id, owner_id, scope_kind],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((_, prev_updated_raw)) = current {
            let prev_updated = parse_u64(prev_updated_raw)?;
            if updated_at_ms < prev_updated {
                return Err(MemoryRepositoryError::InvalidInput(
                    "grant timestamp cannot move backward",
                ));
            }
        }
        let current_rev = current.map(|(rev, _)| rev);
        if let (Some(expected), Some(current)) = (expected_revision, current_rev) {
            if u64::try_from(current).ok() != Some(expected) {
                return Err(MemoryRepositoryError::Conflict("grant revision conflict"));
            }
        } else if expected_revision.is_some() && current_rev.is_none() {
            return Err(MemoryRepositoryError::Conflict("grant does not exist"));
        }
        let next_revision = current_rev
            .map(parse_u64)
            .transpose()?
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(MemoryRepositoryError::Conflict("grant revision overflow"))?;
        transaction.execute(
            "INSERT INTO memory_access_grants
                (subject_id, owner_id, scope_kind, can_read, can_write, expires_at_ms,
                 revision, updated_at_ms, revoked_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL)
             ON CONFLICT(subject_id, owner_id, scope_kind) DO UPDATE SET
                 can_read = excluded.can_read,
                 can_write = excluded.can_write,
                 expires_at_ms = excluded.expires_at_ms,
                 revision = excluded.revision,
                 updated_at_ms = excluded.updated_at_ms,
                 revoked_at_ms = NULL",
            params![
                subject_id,
                owner_id,
                scope_kind,
                can_read,
                can_write,
                expires_at_ms,
                i64::try_from(next_revision)
                    .map_err(|_| MemoryRepositoryError::Conflict("grant revision out of range"))?,
                i64::try_from(updated_at_ms)
                    .map_err(|_| MemoryRepositoryError::InvalidInput("timestamp out of range"))?,
            ],
        )?;
        transaction.commit()?;
        Ok(next_revision)
    }

    /// Grant access through the local service principal. The actor must
    /// already have write authority for the owner's scope; the owner itself
    /// is implicitly authorized. This keeps the storage API usable in tests
    /// while making the FFI path fail closed for an unrelated profile.
    pub fn grant_access_as(
        &mut self,
        actor_id: &str,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        can_read: bool,
        can_write: bool,
        expires_at_ms: Option<u64>,
        expected_revision: Option<u64>,
        updated_at_ms: u64,
    ) -> Result<u64, MemoryRepositoryError> {
        self.require_access(actor_id, owner_id, scope_kind, true, updated_at_ms)?;
        if actor_id != owner_id {
            // Non-owner delegates may never self-renew/escalate their own grant or backdate timestamps.
            if actor_id == subject_id {
                return Err(MemoryRepositoryError::PermissionDenied);
            }
            let actor_grant: Option<(Option<i64>, i64)> = self
                .connection
                .query_row(
                    "SELECT expires_at_ms, updated_at_ms FROM memory_access_grants
                     WHERE subject_id = ?1 AND owner_id = ?2 AND scope_kind = ?3",
                    params![actor_id, owner_id, scope_kind],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((actor_expires_raw, actor_updated_raw)) = actor_grant else {
                return Err(MemoryRepositoryError::PermissionDenied);
            };
            let actor_updated = parse_u64(actor_updated_raw)?;
            if updated_at_ms < actor_updated {
                return Err(MemoryRepositoryError::PermissionDenied);
            }
            if let Some(actor_exp_i64) = actor_expires_raw {
                let actor_exp = u64::try_from(actor_exp_i64)
                    .map_err(|_| MemoryRepositoryError::PermissionDenied)?;
                match expires_at_ms {
                    Some(sub_exp) if sub_exp <= actor_exp => {}
                    _ => return Err(MemoryRepositoryError::PermissionDenied),
                }
            }
        }
        self.grant_access(
            subject_id,
            owner_id,
            scope_kind,
            can_read,
            can_write,
            expires_at_ms,
            expected_revision,
            updated_at_ms,
        )
    }

    pub fn revoke_access(
        &mut self,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        expected_revision: u64,
        revoked_at_ms: u64,
    ) -> Result<u64, MemoryRepositoryError> {
        validate_identity(subject_id, owner_id, scope_kind, revoked_at_ms)?;
        let transaction = self.connection.transaction()?;
        let current: i64 = transaction
            .query_row(
                "SELECT revision FROM memory_access_grants
                 WHERE subject_id = ?1 AND owner_id = ?2 AND scope_kind = ?3",
                params![subject_id, owner_id, scope_kind],
                |row| row.get(0),
            )
            .optional()?
            .ok_or(MemoryRepositoryError::Conflict("grant does not exist"))?;
        if u64::try_from(current).ok() != Some(expected_revision) {
            return Err(MemoryRepositoryError::Conflict("grant revision conflict"));
        }
        let next_revision = expected_revision
            .checked_add(1)
            .ok_or(MemoryRepositoryError::Conflict("grant revision overflow"))?;
        transaction.execute(
            "UPDATE memory_access_grants
             SET can_read = 0, can_write = 0, revision = ?1, revoked_at_ms = ?2,
                 updated_at_ms = ?2
             WHERE subject_id = ?3 AND owner_id = ?4 AND scope_kind = ?5 AND revision = ?6",
            params![
                i64::try_from(next_revision)
                    .map_err(|_| MemoryRepositoryError::Conflict("grant revision out of range"))?,
                i64::try_from(revoked_at_ms)
                    .map_err(|_| MemoryRepositoryError::InvalidInput("timestamp out of range"))?,
                subject_id,
                owner_id,
                scope_kind,
                i64::try_from(expected_revision)
                    .map_err(|_| MemoryRepositoryError::Conflict("grant revision out of range"))?,
            ],
        )?;
        transaction.commit()?;
        Ok(next_revision)
    }

    pub fn revoke_access_as(
        &mut self,
        actor_id: &str,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        expected_revision: u64,
        revoked_at_ms: u64,
    ) -> Result<u64, MemoryRepositoryError> {
        self.require_access(actor_id, owner_id, scope_kind, true, revoked_at_ms)?;
        self.revoke_access(
            subject_id,
            owner_id,
            scope_kind,
            expected_revision,
            revoked_at_ms,
        )
    }

    fn require_access(
        &self,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        write: bool,
        now_ms: u64,
    ) -> Result<(), MemoryRepositoryError> {
        Self::require_access_from(
            &self.connection,
            subject_id,
            owner_id,
            scope_kind,
            write,
            now_ms,
        )
    }

    fn require_access_from(
        connection: &Connection,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        write: bool,
        now_ms: u64,
    ) -> Result<(), MemoryRepositoryError> {
        validate_identity(subject_id, owner_id, scope_kind, now_ms)?;
        if subject_id == owner_id {
            return Ok(());
        }
        type AccessGrantRow = (i64, i64, Option<i64>, Option<i64>, i64);
        let permission: Option<AccessGrantRow> = connection
            .query_row(
                "SELECT can_read, can_write, expires_at_ms, revoked_at_ms, updated_at_ms
                 FROM memory_access_grants
                 WHERE subject_id = ?1 AND owner_id = ?2 AND scope_kind = ?3",
                params![subject_id, owner_id, scope_kind],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((can_read, can_write, expires_at_ms, revoked_at_ms, grant_updated_raw)) =
            permission
        else {
            return Err(MemoryRepositoryError::PermissionDenied);
        };
        let grant_updated_ms = u64::try_from(grant_updated_raw).unwrap_or(u64::MAX);
        // Never allow caller-backdated timestamps to bypass authoritative wall-clock expiry.
        let authoritative_now_ms = now_ms.max(current_time_ms()).max(grant_updated_ms);
        let active = revoked_at_ms.is_none()
            && expires_at_ms.is_none_or(|expires| {
                u64::try_from(expires)
                    .ok()
                    .is_some_and(|value| value > authoritative_now_ms)
            });
        let allowed = if write { can_write == 1 } else { can_read == 1 };
        if active && allowed {
            Ok(())
        } else {
            Err(MemoryRepositoryError::PermissionDenied)
        }
    }

    pub fn capture(
        &mut self,
        memory_id: u128,
        owner_id: &str,
        scope_kind: &str,
        content: &str,
        observed_at_ms: u64,
        request_id: u128,
    ) -> Result<MemoryCaptureOutcome, MemoryRepositoryError> {
        self.capture_with_kind_as(
            memory_id,
            owner_id,
            owner_id,
            scope_kind,
            DEFAULT_MEMORY_KIND,
            content,
            observed_at_ms,
            request_id,
        )
    }

    pub fn capture_as(
        &mut self,
        memory_id: u128,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        content: &str,
        observed_at_ms: u64,
        request_id: u128,
    ) -> Result<MemoryCaptureOutcome, MemoryRepositoryError> {
        self.capture_with_kind_as(
            memory_id,
            subject_id,
            owner_id,
            scope_kind,
            DEFAULT_MEMORY_KIND,
            content,
            observed_at_ms,
            request_id,
        )
    }

    pub fn capture_with_kind_as(
        &mut self,
        memory_id: u128,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        memory_kind: &str,
        content: &str,
        observed_at_ms: u64,
        request_id: u128,
    ) -> Result<MemoryCaptureOutcome, MemoryRepositoryError> {
        self.capture_with_kind_as_provenance(
            memory_id,
            subject_id,
            owner_id,
            scope_kind,
            memory_kind,
            content,
            observed_at_ms,
            request_id,
            None,
        )
    }

    /// Capture a candidate together with the sealed nudge provenance that
    /// produced it. The candidate remains CANDIDATE/UNREVIEWED until an
    /// explicit validation call promotes or rejects it.
    pub fn capture_nudged_candidate(
        &mut self,
        memory_id: u128,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        memory_kind: &str,
        content: &str,
        observed_at_ms: u64,
        request_id: u128,
        provenance: &MemoryNudgeProvenance,
    ) -> Result<MemoryCaptureOutcome, MemoryRepositoryError> {
        if provenance.source_session_id == 0
            || provenance.nudge_id == 0
            || provenance.nudge_hash == [0; 32]
            || provenance.candidate_hash == [0; 32]
            || provenance.relevance_score_micros > 1_000_000
            || provenance.candidate_hash != MemoryCandidate::content_hash_for(content)
        {
            return Err(MemoryRepositoryError::InvalidInput(
                "invalid memory nudge provenance",
            ));
        }
        self.capture_with_kind_as_provenance(
            memory_id,
            subject_id,
            owner_id,
            scope_kind,
            memory_kind,
            content,
            observed_at_ms,
            request_id,
            Some(provenance),
        )
    }

    fn capture_with_kind_as_provenance(
        &mut self,
        memory_id: u128,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        memory_kind: &str,
        content: &str,
        observed_at_ms: u64,
        request_id: u128,
        provenance: Option<&MemoryNudgeProvenance>,
    ) -> Result<MemoryCaptureOutcome, MemoryRepositoryError> {
        if memory_id == 0 || request_id == 0 {
            return Err(MemoryRepositoryError::InvalidInput("ids must be non-zero"));
        }
        if owner_id.trim().is_empty() || owner_id.len() > 256 {
            return Err(MemoryRepositoryError::InvalidInput(
                "owner_id must be non-empty",
            ));
        }
        if !valid_scope(scope_kind) || scope_kind.len() > 64 {
            return Err(MemoryRepositoryError::InvalidInput("invalid scope_kind"));
        }
        if !valid_memory_kind(memory_kind) || memory_kind.len() > 64 {
            return Err(MemoryRepositoryError::InvalidInput("invalid memory_kind"));
        }
        if content.trim().is_empty()
            || content.len() > MAX_MEMORY_CONTENT_BYTES
            || observed_at_ms == 0
        {
            return Err(MemoryRepositoryError::InvalidInput(
                "content and observed_at_ms must be non-empty",
            ));
        }

        let content_hash = hash_content(memory_id, owner_id, scope_kind, content);
        let request_hash = hash_request(request_id, memory_id, owner_id, scope_kind, content);
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::require_access_from(
            &transaction,
            subject_id,
            owner_id,
            scope_kind,
            true,
            observed_at_ms,
        )?;
        if let Some(existing) = transaction
            .query_row(
                "SELECT request_hash, content_hash, memory_kind FROM memory_records WHERE request_id = ?1",
                params![request_id.to_string()],
                |row| {
                    let request_hash: Vec<u8> = row.get(0)?;
                    let content_hash: Vec<u8> = row.get(1)?;
                    let memory_kind: String = row.get(2)?;
                    Ok((request_hash, content_hash, memory_kind))
                },
            )
            .optional()?
        {
            if existing.0.as_slice() != request_hash || existing.2 != memory_kind {
                return Err(MemoryRepositoryError::IdempotencyConflict);
            }
            let existing_hash: [u8; 32] = existing
                .1
                .try_into()
                .map_err(|_| MemoryRepositoryError::Conflict("invalid stored content hash"))?;
            let index_pending = transaction
                .query_row(
                    "SELECT COUNT(*) FROM memory_index_dirty WHERE memory_id = ?1",
                    params![memory_id.to_string()],
                    |row| row.get::<_, i64>(0),
                )?
                > 0;
            return Ok(MemoryCaptureOutcome {
                content_hash: existing_hash,
                created: false,
                index_pending,
            });
        }

        if let Some(lifecycle) = transaction
            .query_row(
                "SELECT lifecycle FROM memory_records WHERE memory_id = ?1",
                params![memory_id.to_string()],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        {
            if matches!(lifecycle.as_str(), "TOMBSTONED" | "PURGED") {
                return Err(MemoryRepositoryError::Conflict(
                    "forgotten memory cannot be recaptured",
                ));
            }
            return Err(MemoryRepositoryError::Conflict("memory id already exists"));
        }
        transaction.execute(
            "INSERT INTO memory_records
                (memory_id, owner_id, scope_kind, memory_kind, content_hash, content, lifecycle,
                 validation, revision, observed_at_ms, request_id, request_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'CANDIDATE', 'UNREVIEWED', 1, ?7, ?8, ?9)",
            params![
                memory_id.to_string(),
                owner_id,
                scope_kind,
                memory_kind,
                content_hash.as_slice(),
                content,
                i64::try_from(observed_at_ms)
                    .map_err(|_| MemoryRepositoryError::InvalidInput("timestamp out of range"))?,
                request_id.to_string(),
                request_hash.as_slice(),
            ],
        )?;
        transaction.execute(
            "INSERT INTO memory_revisions
                (memory_id, revision, content_hash, content, created_at_ms, request_id)
             VALUES (?1, 1, ?2, ?3, ?4, ?5)",
            params![
                memory_id.to_string(),
                content_hash.as_slice(),
                content,
                i64::try_from(observed_at_ms)
                    .map_err(|_| MemoryRepositoryError::InvalidInput("timestamp out of range"))?,
                request_id.to_string(),
            ],
        )?;
        insert_event(
            &transaction,
            memory_id,
            "MemoryCandidateCreated",
            1,
            request_id,
            request_hash,
            Some(content_hash),
            observed_at_ms,
        )?;
        if let Some(provenance) = provenance {
            transaction.execute(
                "INSERT INTO memory_nudge_provenance
                    (memory_id, source_session_id, nudge_id, nudge_hash, candidate_hash,
                     relevance_score_micros)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    memory_id.to_string(),
                    provenance.source_session_id.to_string(),
                    provenance.nudge_id.to_string(),
                    provenance.nudge_hash.as_slice(),
                    provenance.candidate_hash.as_slice(),
                    i64::from(provenance.relevance_score_micros),
                ],
            )?;
        }
        Self::sync_index_in_transaction(&transaction, memory_id, Some(observed_at_ms))?;
        transaction.commit()?;
        Ok(MemoryCaptureOutcome {
            content_hash,
            created: true,
            index_pending: false,
        })
    }

    pub fn inspect(
        &self,
        memory_id: u128,
        owner_id: &str,
        scope_kind: &str,
    ) -> Result<Option<MemoryRecordView>, MemoryRepositoryError> {
        self.inspect_as(memory_id, owner_id, owner_id, scope_kind)
    }

    pub fn inspect_as(
        &self,
        memory_id: u128,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
    ) -> Result<Option<MemoryRecordView>, MemoryRepositoryError> {
        self.require_access(subject_id, owner_id, scope_kind, false, current_time_ms())?;
        if memory_id == 0 || owner_id.trim().is_empty() || !valid_scope(scope_kind) {
            return Err(MemoryRepositoryError::InvalidInput("invalid memory lookup"));
        }
        self.connection
            .query_row(
                "SELECT r.memory_id, r.owner_id, r.scope_kind, r.memory_kind, r.lifecycle, r.validation,
                        r.validation_basis, r.validation_reason, r.revision,
                        r.observed_at_ms, r.content_hash, r.content,
                        p.source_session_id, p.nudge_id, p.nudge_hash, p.candidate_hash,
                        p.relevance_score_micros
                 FROM memory_records r
                 LEFT JOIN memory_nudge_provenance p ON p.memory_id = r.memory_id
                 WHERE r.memory_id = ?1 AND r.owner_id = ?2 AND r.scope_kind = ?3",
                params![memory_id.to_string(), owner_id, scope_kind],
                |row| {
                    let memory_kind: String = row.get(3)?;
                    if !valid_memory_kind(&memory_kind) {
                        return Err(rusqlite::Error::InvalidQuery);
                    }
                    Ok(MemoryRecordView {
                        memory_id: parse_id(row.get(0)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        owner_id: row.get(1)?,
                        scope_kind: row.get(2)?,
                        memory_kind,
                        lifecycle: row.get(4)?,
                        validation: row.get(5)?,
                        validation_basis: row.get(6)?,
                        validation_reason: row.get(7)?,
                        revision: parse_u64(row.get(8)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        observed_at_ms: parse_u64(row.get(9)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        content_hash: decode_hash(row.get(10)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        content: row.get(11)?,
                        source_session_id: parse_optional_id(row.get(12)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        nudge_id: parse_optional_id(row.get(13)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        nudge_hash: decode_hash(row.get(14)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        candidate_hash: decode_hash(row.get(15)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        relevance_score_micros: row
                            .get::<_, Option<i64>>(16)?
                            .map(|value| {
                                u32::try_from(value).map_err(|_| rusqlite::Error::InvalidQuery)
                            })
                            .transpose()?,
                    })
                },
            )
            .optional()
            .map_err(MemoryRepositoryError::Sqlite)
    }

    /// Apply a human/agent validation decision to a live memory record.
    ///
    /// Validation is deliberately a storage-only operation: callers must
    /// provide the evidence basis or rejection reason, while no model or
    /// network call is allowed inside this transaction. Accepted records are
    /// promoted to ACTIVE and remain searchable; rejected/quarantined records
    /// remain candidates and are removed from the FTS projection.
    pub fn validate(
        &mut self,
        memory_id: u128,
        owner_id: &str,
        scope_kind: &str,
        validation: &str,
        basis: Option<&str>,
        reason: Option<&str>,
        expected_revision: u64,
        request_id: u128,
        observed_at_ms: u64,
    ) -> Result<u64, MemoryRepositoryError> {
        self.validate_as(
            memory_id,
            owner_id,
            owner_id,
            scope_kind,
            validation,
            basis,
            reason,
            expected_revision,
            request_id,
            observed_at_ms,
        )
    }

    pub fn validate_as(
        &mut self,
        memory_id: u128,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        validation: &str,
        basis: Option<&str>,
        reason: Option<&str>,
        expected_revision: u64,
        request_id: u128,
        observed_at_ms: u64,
    ) -> Result<u64, MemoryRepositoryError> {
        if memory_id == 0 || request_id == 0 || observed_at_ms == 0 {
            return Err(MemoryRepositoryError::InvalidInput(
                "ids and time must be non-zero",
            ));
        }
        if owner_id.trim().is_empty()
            || owner_id.len() > 256
            || !valid_scope(scope_kind)
            || scope_kind.len() > 64
        {
            return Err(MemoryRepositoryError::InvalidInput("invalid memory scope"));
        }
        let basis = basis.map(str::trim).filter(|value| !value.is_empty());
        let reason = reason.map(str::trim).filter(|value| !value.is_empty());
        match validation {
            "ACCEPTED" if basis.is_some() && reason.is_none() => {}
            "REJECTED" | "QUARANTINED" if reason.is_some() && basis.is_none() => {}
            "ACCEPTED" => {
                return Err(MemoryRepositoryError::InvalidInput(
                    "accepted validation requires a non-empty basis and no reason",
                ));
            }
            "REJECTED" | "QUARANTINED" => {
                return Err(MemoryRepositoryError::InvalidInput(
                    "rejected or quarantined validation requires a reason and no basis",
                ));
            }
            _ => {
                return Err(MemoryRepositoryError::InvalidInput(
                    "validation must be ACCEPTED, REJECTED, or QUARANTINED",
                ));
            }
        }
        if basis.is_some_and(|value| value.len() > 16 * 1024)
            || reason.is_some_and(|value| value.len() > 16 * 1024)
        {
            return Err(MemoryRepositoryError::InvalidInput(
                "validation evidence exceeds the maximum size",
            ));
        }
        let request_material = format!(
            "validation:{validation}:{}:{}",
            basis.unwrap_or_default(),
            reason.unwrap_or_default()
        );
        let request_hash = hash_request(
            request_id,
            memory_id,
            owner_id,
            scope_kind,
            &request_material,
        );
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::require_access_from(
            &transaction,
            subject_id,
            owner_id,
            scope_kind,
            true,
            observed_at_ms,
        )?;
        if let Some(existing) = transaction
            .query_row(
                "SELECT request_hash, revision FROM memory_events WHERE request_id = ?1",
                params![request_id.to_string()],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?
        {
            if existing.0.as_slice() != request_hash {
                return Err(MemoryRepositoryError::IdempotencyConflict);
            }
            return parse_u64(existing.1);
        }
        let current: Option<(String, i64, Option<Vec<u8>>)> = transaction
            .query_row(
                "SELECT lifecycle, revision, content_hash FROM memory_records
                 WHERE memory_id = ?1 AND owner_id = ?2 AND scope_kind = ?3",
                params![memory_id.to_string(), owner_id, scope_kind],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((lifecycle, revision, content_hash)) = current else {
            return Err(MemoryRepositoryError::Conflict("memory not found in scope"));
        };
        if lifecycle == "PURGED" || lifecycle == "TOMBSTONED" {
            return Err(MemoryRepositoryError::Conflict(
                "only a live memory can be validated",
            ));
        }
        let revision = parse_u64(revision)?;
        if revision != expected_revision {
            return Err(MemoryRepositoryError::Conflict("memory revision conflict"));
        }
        let next_revision = revision
            .checked_add(1)
            .ok_or(MemoryRepositoryError::Conflict("memory revision overflow"))?;
        let next_lifecycle = if validation == "ACCEPTED" {
            "ACTIVE"
        } else {
            "CANDIDATE"
        };
        let changed = transaction.execute(
            "UPDATE memory_records
             SET lifecycle = ?1, validation = ?2, validation_basis = ?3,
                 validation_reason = ?4, revision = ?5, observed_at_ms = ?6
             WHERE memory_id = ?7 AND owner_id = ?8 AND scope_kind = ?9 AND revision = ?10",
            params![
                next_lifecycle,
                validation,
                basis,
                reason,
                i64::try_from(next_revision)
                    .map_err(|_| MemoryRepositoryError::Conflict("memory revision out of range"))?,
                i64::try_from(observed_at_ms)
                    .map_err(|_| MemoryRepositoryError::InvalidInput("timestamp out of range"))?,
                memory_id.to_string(),
                owner_id,
                scope_kind,
                i64::try_from(expected_revision)
                    .map_err(|_| MemoryRepositoryError::Conflict("memory revision out of range"))?,
            ],
        )?;
        if changed != 1 {
            return Err(MemoryRepositoryError::Conflict("memory revision conflict"));
        }
        insert_event(
            &transaction,
            memory_id,
            "MemoryValidated",
            next_revision,
            request_id,
            request_hash,
            decode_hash(content_hash.clone())?,
            observed_at_ms,
        )?;
        Self::sync_index_in_transaction(&transaction, memory_id, Some(observed_at_ms))?;
        transaction.commit()?;
        Ok(next_revision)
    }

    pub fn search_candidates(
        &self,
        query: &str,
        owner_id: &str,
        scope_kind: &str,
        top_k: usize,
    ) -> Result<Vec<MemoryRecordView>, MemoryRepositoryError> {
        self.search_candidates_as(query, owner_id, owner_id, scope_kind, top_k)
    }

    pub fn search_candidates_as(
        &self,
        query: &str,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        top_k: usize,
    ) -> Result<Vec<MemoryRecordView>, MemoryRepositoryError> {
        self.require_access(subject_id, owner_id, scope_kind, false, current_time_ms())?;
        if query.trim().is_empty()
            || query.len() > MAX_MEMORY_QUERY_BYTES
            || owner_id.trim().is_empty()
            || owner_id.len() > 256
            || !valid_scope(scope_kind)
            || scope_kind.len() > 64
            || top_k == 0
            || top_k > 100
        {
            return Err(MemoryRepositoryError::InvalidInput("invalid memory search"));
        }
        let fts_terms = query
            .split_whitespace()
            .map(|term| {
                term.trim_matches(|ch: char| !ch.is_alphanumeric() && ch != '_' && ch != '-')
            })
            .filter(|term| term.chars().any(char::is_alphanumeric))
            .take(32)
            .map(|term| format!("\"{}\"", term.replace('"', "\"\"")))
            .collect::<Vec<_>>();
        if fts_terms.is_empty() {
            return Ok(Vec::new());
        }
        let mut statement = self.connection.prepare(
            "SELECT r.memory_id, r.owner_id, r.scope_kind, r.memory_kind, r.lifecycle, r.validation,
                    r.validation_basis, r.validation_reason, r.revision, r.observed_at_ms, r.content_hash,
                    p.source_session_id, p.nudge_id, p.nudge_hash, p.candidate_hash,
                    p.relevance_score_micros
             FROM memory_records_fts f
             JOIN memory_records r ON r.memory_id = f.memory_id
             LEFT JOIN memory_nudge_provenance p ON p.memory_id = r.memory_id
             WHERE memory_records_fts MATCH ?1
               AND r.owner_id = ?2 AND r.scope_kind = ?3
               AND r.lifecycle IN ('CANDIDATE', 'ACTIVE')
               AND r.validation IN ('UNREVIEWED', 'ACCEPTED')
             ORDER BY bm25(memory_records_fts), r.observed_at_ms DESC
             LIMIT ?4",
        )?;
        let limit = i64::try_from(top_k).unwrap_or(100);
        let run_fts = |statement: &mut rusqlite::Statement<'_>,
                       fts_expr: &str|
         -> Result<Vec<MemoryRecordView>, MemoryRepositoryError> {
            let rows =
                statement.query_map(params![fts_expr, owner_id, scope_kind, limit], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, Option<String>>(6)?,
                        row.get::<_, Option<String>>(7)?,
                        row.get::<_, i64>(8)?,
                        row.get::<_, i64>(9)?,
                        row.get::<_, Option<Vec<u8>>>(10)?,
                        row.get::<_, Option<String>>(11)?,
                        row.get::<_, Option<String>>(12)?,
                        row.get::<_, Option<Vec<u8>>>(13)?,
                        row.get::<_, Option<Vec<u8>>>(14)?,
                        row.get::<_, Option<i64>>(15)?,
                    ))
                })?;
            rows.map(|row| {
                let (
                    memory_id,
                    owner_id,
                    scope_kind,
                    memory_kind,
                    lifecycle,
                    validation,
                    validation_basis,
                    validation_reason,
                    revision,
                    observed_at_ms,
                    content_hash,
                    source_session_id,
                    nudge_id,
                    nudge_hash,
                    candidate_hash,
                    relevance_score_micros,
                ) = row?;
                Ok(MemoryRecordView {
                    memory_id: parse_id(memory_id)?,
                    owner_id,
                    scope_kind,
                    memory_kind: if valid_memory_kind(&memory_kind) {
                        memory_kind
                    } else {
                        return Err(MemoryRepositoryError::Conflict(
                            "invalid stored memory kind",
                        ));
                    },
                    lifecycle,
                    validation,
                    validation_basis,
                    validation_reason,
                    revision: parse_u64(revision)?,
                    observed_at_ms: parse_u64(observed_at_ms)?,
                    content_hash: decode_hash(content_hash)?,
                    content: None,
                    source_session_id: parse_optional_id(source_session_id)?,
                    nudge_id: parse_optional_id(nudge_id)?,
                    nudge_hash: decode_hash(nudge_hash)?,
                    candidate_hash: decode_hash(candidate_hash)?,
                    relevance_score_micros: relevance_score_micros
                        .map(|value| {
                            u32::try_from(value).map_err(|_| {
                                MemoryRepositoryError::Conflict("invalid stored score")
                            })
                        })
                        .transpose()?,
                })
            })
            .collect()
        };

        let and_query = fts_terms.join(" AND ");
        let mut results = run_fts(&mut statement, &and_query)?;
        if results.len() < top_k && fts_terms.len() > 1 {
            let or_query = fts_terms.join(" OR ");
            for candidate in run_fts(&mut statement, &or_query)? {
                if results.len() >= top_k {
                    break;
                }
                if !results
                    .iter()
                    .any(|existing| existing.memory_id == candidate.memory_id)
                {
                    results.push(candidate);
                }
            }
        }
        Ok(results)
    }

    pub fn link_file_relation_as(
        &mut self,
        relation_id: u128,
        memory_id: u128,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        project_id: &str,
        relative_path: &str,
        source_revision: &str,
        source_content_hash: [u8; 32],
        expected_memory_revision: u64,
        expected_memory_content_hash: [u8; 32],
        observed_at_ms: u64,
    ) -> Result<MemoryFileRelationView, MemoryRepositoryError> {
        validate_file_relation_input(
            relation_id,
            memory_id,
            project_id,
            relative_path,
            source_revision,
            expected_memory_revision,
            observed_at_ms,
        )?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::require_access_from(
            &transaction,
            subject_id,
            owner_id,
            scope_kind,
            true,
            observed_at_ms,
        )?;

        let current: Option<CurrentMemoryRow> = transaction
            .query_row(
                "SELECT lifecycle, validation, revision, content_hash, content
                 FROM memory_records
                 WHERE memory_id = ?1 AND owner_id = ?2 AND scope_kind = ?3",
                params![memory_id.to_string(), owner_id, scope_kind],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((lifecycle, validation, revision, content_hash, content)) = current else {
            return Err(MemoryRepositoryError::Conflict("memory not found in scope"));
        };
        if !matches!(lifecycle.as_str(), "CANDIDATE" | "ACTIVE")
            || !matches!(validation.as_str(), "UNREVIEWED" | "ACCEPTED")
            || content.is_none()
        {
            return Err(MemoryRepositoryError::Conflict(
                "memory is not eligible for a file relation",
            ));
        }
        if parse_u64(revision)? != expected_memory_revision {
            return Err(MemoryRepositoryError::Conflict("memory revision conflict"));
        }
        let current_hash = content_hash.ok_or(MemoryRepositoryError::Conflict(
            "memory content is unavailable",
        ))?;
        if current_hash.as_slice() != expected_memory_content_hash.as_slice() {
            return Err(MemoryRepositoryError::Conflict(
                "memory content hash conflict",
            ));
        }

        if let Some(existing) =
            load_memory_file_relation(&transaction, relation_id, owner_id, scope_kind)?
        {
            if existing.memory_id == memory_id
                && existing.project_id == project_id
                && existing.relative_path == relative_path
                && existing.source_revision == source_revision
                && existing.source_content_hash == source_content_hash
                && existing.memory_revision == expected_memory_revision
                && existing.memory_content_hash == expected_memory_content_hash
            {
                transaction.commit()?;
                return Ok(existing);
            }
            return Err(MemoryRepositoryError::Conflict(
                "file relation identifier has different evidence",
            ));
        }
        let relation_id_in_use: bool = transaction.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM memory_file_relations WHERE relation_id = ?1
             )",
            params![relation_id.to_string()],
            |row| row.get(0),
        )?;
        if relation_id_in_use {
            return Err(MemoryRepositoryError::Conflict(
                "file relation identifier conflict",
            ));
        }

        let duplicate_target: Option<DuplicateRelationRow> = transaction
            .query_row(
                "SELECT relation_id, source_revision, source_content_hash,
                        memory_revision, memory_content_hash
                 FROM memory_file_relations
                 WHERE memory_id = ?1 AND owner_id = ?2 AND scope_kind = ?3
                   AND project_id = ?4 AND relative_path = ?5",
                params![
                    memory_id.to_string(),
                    owner_id,
                    scope_kind,
                    project_id,
                    relative_path
                ],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        if let Some((
            existing_relation_id,
            existing_source_revision,
            existing_source_hash,
            existing_memory_revision,
            existing_memory_hash,
        )) = duplicate_target
        {
            if existing_source_revision == source_revision
                && existing_source_hash.as_slice() == source_content_hash.as_slice()
                && parse_u64(existing_memory_revision)? == expected_memory_revision
                && existing_memory_hash.as_slice() == expected_memory_content_hash.as_slice()
            {
                let existing = load_memory_file_relation(
                    &transaction,
                    parse_id(existing_relation_id)?,
                    owner_id,
                    scope_kind,
                )?
                .ok_or(MemoryRepositoryError::Conflict(
                    "file relation could not be read after idempotent retry",
                ))?;
                transaction.commit()?;
                return Ok(existing);
            }
            return Err(MemoryRepositoryError::Conflict(
                "file relation target has different evidence",
            ));
        }

        transaction.execute(
            "INSERT INTO memory_file_relations
                (relation_id, memory_id, owner_id, scope_kind, project_id, relative_path,
                 source_revision, source_content_hash, memory_revision, memory_content_hash,
                 created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                relation_id.to_string(),
                memory_id.to_string(),
                owner_id,
                scope_kind,
                project_id,
                relative_path,
                source_revision,
                source_content_hash.as_slice(),
                i64::try_from(expected_memory_revision).map_err(|_| {
                    MemoryRepositoryError::InvalidInput("memory revision is out of range")
                })?,
                expected_memory_content_hash.as_slice(),
                i64::try_from(observed_at_ms)
                    .map_err(|_| MemoryRepositoryError::InvalidInput("timestamp out of range"))?,
            ],
        )?;
        let relation = load_memory_file_relation(&transaction, relation_id, owner_id, scope_kind)?
            .ok_or(MemoryRepositoryError::Conflict(
                "file relation could not be read after insertion",
            ))?;
        transaction.commit()?;
        Ok(relation)
    }

    pub fn list_file_relations_as(
        &mut self,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        project_id: &str,
        relative_path: &str,
    ) -> Result<Vec<MemoryFileRelationView>, MemoryRepositoryError> {
        validate_file_relation_target(project_id, relative_path)?;
        let transaction = self.connection.transaction()?;
        Self::require_access_from(
            &transaction,
            subject_id,
            owner_id,
            scope_kind,
            false,
            current_time_ms(),
        )?;
        let query = format!(
            "{SELECT_MEMORY_FILE_RELATION}
             WHERE relation.owner_id = ?1 AND relation.scope_kind = ?2
               AND relation.project_id = ?3 AND relation.relative_path = ?4
             ORDER BY relation.created_at_ms, relation.relation_id"
        );
        let relations = {
            let mut statement = transaction.prepare(&query)?;
            statement
                .query_map(
                    params![owner_id, scope_kind, project_id, relative_path],
                    stored_file_relation_from_row,
                )?
                .map(|row| decode_stored_file_relation(row?))
                .collect::<Result<Vec<_>, _>>()?
        };
        transaction.commit()?;
        Ok(relations)
    }

    pub fn list_file_relations_page_as(
        &mut self,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        project_id: &str,
        relative_path: &str,
        limit: usize,
        cursor: Option<MemoryFileRelationCursor>,
    ) -> Result<MemoryFileRelationPage, MemoryRepositoryError> {
        validate_file_relation_target(project_id, relative_path)?;
        if !(1..=MAX_FILE_RELATION_PAGE_SIZE).contains(&limit) {
            return Err(MemoryRepositoryError::InvalidInput(
                "file relation page limit is out of range",
            ));
        }
        if cursor.is_some_and(|value| value.created_at_ms == 0 || value.relation_id == 0) {
            return Err(MemoryRepositoryError::InvalidInput(
                "file relation page cursor is invalid",
            ));
        }
        let transaction = self.connection.transaction()?;
        Self::require_access_from(
            &transaction,
            subject_id,
            owner_id,
            scope_kind,
            false,
            current_time_ms(),
        )?;
        let query = match cursor {
            Some(_) => format!(
                "{SELECT_MEMORY_FILE_RELATION}
                 WHERE relation.owner_id = ?1 AND relation.scope_kind = ?2
                   AND relation.project_id = ?3 AND relation.relative_path = ?4
                   AND (relation.created_at_ms, length(relation.relation_id), relation.relation_id)
                       > (?5, length(?6), ?6)
                 ORDER BY relation.created_at_ms, length(relation.relation_id), relation.relation_id
                 LIMIT ?7"
            ),
            None => format!(
                "{SELECT_MEMORY_FILE_RELATION}
                 WHERE relation.owner_id = ?1 AND relation.scope_kind = ?2
                   AND relation.project_id = ?3 AND relation.relative_path = ?4
                 ORDER BY relation.created_at_ms, length(relation.relation_id), relation.relation_id
                 LIMIT ?5"
            ),
        };
        let fetch_limit = i64::try_from(limit + 1).map_err(|_| {
            MemoryRepositoryError::InvalidInput("file relation page limit is out of range")
        })?;
        let mut relations = {
            let mut statement = transaction.prepare(&query)?;
            match cursor {
                Some(value) => {
                    let created_at_ms = i64::try_from(value.created_at_ms).map_err(|_| {
                        MemoryRepositoryError::InvalidInput("file relation cursor is out of range")
                    })?;
                    statement
                        .query_map(
                            params![
                                owner_id,
                                scope_kind,
                                project_id,
                                relative_path,
                                created_at_ms,
                                value.relation_id.to_string(),
                                fetch_limit
                            ],
                            stored_file_relation_from_row,
                        )?
                        .map(|row| decode_stored_file_relation(row?))
                        .collect::<Result<Vec<_>, _>>()?
                }
                None => statement
                    .query_map(
                        params![owner_id, scope_kind, project_id, relative_path, fetch_limit],
                        stored_file_relation_from_row,
                    )?
                    .map(|row| decode_stored_file_relation(row?))
                    .collect::<Result<Vec<_>, _>>()?,
            }
        };
        let has_more = relations.len() > limit;
        relations.truncate(limit);
        let next_cursor = has_more
            .then(|| {
                relations.last().map(|last| MemoryFileRelationCursor {
                    created_at_ms: last.created_at_ms,
                    relation_id: last.relation_id,
                })
            })
            .flatten();
        transaction.commit()?;
        Ok(MemoryFileRelationPage {
            relations,
            next_cursor,
        })
    }

    pub fn list_current_file_relations_for_context_as(
        &mut self,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        project_id: &str,
        relative_path: &str,
        source_content_hash: &[u8; 32],
        limit: usize,
    ) -> Result<Vec<MemoryFileRelationView>, MemoryRepositoryError> {
        validate_file_relation_target(project_id, relative_path)?;
        if limit > MAX_FILE_RELATION_CONTEXT_RESULTS {
            return Err(MemoryRepositoryError::InvalidInput(
                "file relation context limit exceeds maximum",
            ));
        }
        let transaction = self.connection.transaction()?;
        Self::require_access_from(
            &transaction,
            subject_id,
            owner_id,
            scope_kind,
            false,
            current_time_ms(),
        )?;
        let query = format!(
            "{SELECT_MEMORY_FILE_RELATION}
             WHERE relation.owner_id = ?1 AND relation.scope_kind = ?2
               AND relation.project_id = ?3 AND relation.relative_path = ?4
               AND relation.source_content_hash = ?5
               AND memory.lifecycle = 'ACTIVE'
               AND memory.validation = 'ACCEPTED'
               AND memory.content_hash = relation.memory_content_hash
               AND memory.content IS NOT NULL
             ORDER BY relation.created_at_ms, relation.relation_id
             LIMIT ?6"
        );
        let limit = i64::try_from(limit)
            .map_err(|_| MemoryRepositoryError::InvalidInput("file relation limit out of range"))?;
        let relations = {
            let mut statement = transaction.prepare(&query)?;
            statement
                .query_map(
                    params![
                        owner_id,
                        scope_kind,
                        project_id,
                        relative_path,
                        source_content_hash.as_slice(),
                        limit
                    ],
                    stored_file_relation_from_row,
                )?
                .map(|row| decode_stored_file_relation(row?))
                .collect::<Result<Vec<_>, _>>()?
        };
        transaction.commit()?;
        Ok(relations)
    }

    pub fn unlink_file_relation_as(
        &mut self,
        relation_id: u128,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        project_id: &str,
        relative_path: &str,
        observed_at_ms: u64,
    ) -> Result<bool, MemoryRepositoryError> {
        if relation_id == 0 || observed_at_ms == 0 || i64::try_from(observed_at_ms).is_err() {
            return Err(MemoryRepositoryError::InvalidInput(
                "file relation identifier and time must be valid",
            ));
        }
        validate_file_relation_target(project_id, relative_path)?;
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::require_access_from(
            &transaction,
            subject_id,
            owner_id,
            scope_kind,
            true,
            observed_at_ms,
        )?;
        let deleted = transaction.execute(
            "DELETE FROM memory_file_relations
             WHERE relation_id = ?1 AND owner_id = ?2 AND scope_kind = ?3
               AND project_id = ?4 AND relative_path = ?5",
            params![
                relation_id.to_string(),
                owner_id,
                scope_kind,
                project_id,
                relative_path
            ],
        )?;
        transaction.commit()?;
        Ok(deleted > 0)
    }

    pub fn forget(
        &mut self,
        memory_id: u128,
        owner_id: &str,
        scope_kind: &str,
        request_id: u128,
        observed_at_ms: u64,
    ) -> Result<bool, MemoryRepositoryError> {
        self.transition(
            memory_id,
            owner_id,
            owner_id,
            scope_kind,
            request_id,
            observed_at_ms,
            "TOMBSTONED",
            "MemoryTombstoned",
            false,
            None,
        )
    }

    pub fn forget_as(
        &mut self,
        memory_id: u128,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        request_id: u128,
        observed_at_ms: u64,
    ) -> Result<bool, MemoryRepositoryError> {
        self.forget_as_checked(
            memory_id,
            subject_id,
            owner_id,
            scope_kind,
            request_id,
            observed_at_ms,
            None,
        )
    }

    pub fn forget_as_checked(
        &mut self,
        memory_id: u128,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        request_id: u128,
        observed_at_ms: u64,
        expected_revision: Option<u64>,
    ) -> Result<bool, MemoryRepositoryError> {
        self.transition(
            memory_id,
            subject_id,
            owner_id,
            scope_kind,
            request_id,
            observed_at_ms,
            "TOMBSTONED",
            "MemoryTombstoned",
            false,
            expected_revision,
        )
    }

    pub fn correct(
        &mut self,
        memory_id: u128,
        owner_id: &str,
        scope_kind: &str,
        content: &str,
        expected_revision: u64,
        request_id: u128,
        observed_at_ms: u64,
    ) -> Result<u64, MemoryRepositoryError> {
        self.correct_as(
            memory_id,
            owner_id,
            owner_id,
            scope_kind,
            content,
            expected_revision,
            request_id,
            observed_at_ms,
        )
    }

    pub fn correct_as(
        &mut self,
        memory_id: u128,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        content: &str,
        expected_revision: u64,
        request_id: u128,
        observed_at_ms: u64,
    ) -> Result<u64, MemoryRepositoryError> {
        if memory_id == 0 || request_id == 0 || observed_at_ms == 0 {
            return Err(MemoryRepositoryError::InvalidInput(
                "ids and time must be non-zero",
            ));
        }
        if owner_id.trim().is_empty()
            || owner_id.len() > 256
            || !valid_scope(scope_kind)
            || scope_kind.len() > 64
            || content.trim().is_empty()
            || content.len() > MAX_MEMORY_CONTENT_BYTES
        {
            return Err(MemoryRepositoryError::InvalidInput(
                "invalid correction input",
            ));
        }
        let request_hash = hash_request(request_id, memory_id, owner_id, scope_kind, content);
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::require_access_from(
            &transaction,
            subject_id,
            owner_id,
            scope_kind,
            true,
            observed_at_ms,
        )?;
        if let Some(existing) = transaction
            .query_row(
                "SELECT request_hash, revision FROM memory_events WHERE request_id = ?1",
                params![request_id.to_string()],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?
        {
            if existing.0.as_slice() != request_hash {
                return Err(MemoryRepositoryError::IdempotencyConflict);
            }
            return parse_u64(existing.1);
        }
        let current: Option<(String, i64)> = transaction
            .query_row(
                "SELECT lifecycle, revision FROM memory_records
                 WHERE memory_id = ?1 AND owner_id = ?2 AND scope_kind = ?3",
                params![memory_id.to_string(), owner_id, scope_kind],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((lifecycle, revision)) = current else {
            return Err(MemoryRepositoryError::Conflict("memory not found in scope"));
        };
        if lifecycle == "PURGED" || lifecycle == "TOMBSTONED" {
            return Err(MemoryRepositoryError::Conflict(
                "only a live memory can be corrected",
            ));
        }
        let revision = parse_u64(revision)?;
        if revision != expected_revision {
            return Err(MemoryRepositoryError::Conflict("memory revision conflict"));
        }
        let next_revision = revision
            .checked_add(1)
            .ok_or(MemoryRepositoryError::Conflict("memory revision overflow"))?;
        let content_hash = hash_content(memory_id, owner_id, scope_kind, content);
        transaction.execute(
            "INSERT INTO memory_revisions
                (memory_id, revision, content_hash, content, created_at_ms, request_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                memory_id.to_string(),
                i64::try_from(next_revision)
                    .map_err(|_| MemoryRepositoryError::Conflict("memory revision out of range"))?,
                content_hash.as_slice(),
                content,
                i64::try_from(observed_at_ms)
                    .map_err(|_| MemoryRepositoryError::InvalidInput("timestamp out of range"))?,
                request_id.to_string(),
            ],
        )?;
        let changed = transaction.execute(
            "UPDATE memory_records
             SET content_hash = ?1, content = ?2, lifecycle = 'CANDIDATE', validation = 'UNREVIEWED',
                 validation_basis = NULL, validation_reason = NULL,
                 revision = ?3, observed_at_ms = ?4
             WHERE memory_id = ?5 AND owner_id = ?6 AND scope_kind = ?7 AND revision = ?8",
            params![
                content_hash.as_slice(),
                content,
                i64::try_from(next_revision)
                    .map_err(|_| MemoryRepositoryError::Conflict("memory revision out of range"))?,
                i64::try_from(observed_at_ms)
                    .map_err(|_| MemoryRepositoryError::InvalidInput("timestamp out of range"))?,
                memory_id.to_string(),
                owner_id,
                scope_kind,
                i64::try_from(expected_revision)
                    .map_err(|_| MemoryRepositoryError::Conflict("memory revision out of range"))?,
            ],
        )?;
        if changed != 1 {
            return Err(MemoryRepositoryError::Conflict("memory revision conflict"));
        }
        insert_event(
            &transaction,
            memory_id,
            "MemoryCorrected",
            next_revision,
            request_id,
            request_hash,
            Some(content_hash),
            observed_at_ms,
        )?;
        Self::sync_index_in_transaction(&transaction, memory_id, Some(observed_at_ms))?;
        transaction.commit()?;
        Ok(next_revision)
    }

    pub fn restore(
        &mut self,
        memory_id: u128,
        owner_id: &str,
        scope_kind: &str,
        request_id: u128,
        observed_at_ms: u64,
    ) -> Result<bool, MemoryRepositoryError> {
        self.transition(
            memory_id,
            owner_id,
            owner_id,
            scope_kind,
            request_id,
            observed_at_ms,
            "CANDIDATE",
            "MemoryRestored",
            true,
            None,
        )
    }

    pub fn restore_as(
        &mut self,
        memory_id: u128,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        request_id: u128,
        observed_at_ms: u64,
    ) -> Result<bool, MemoryRepositoryError> {
        self.restore_as_checked(
            memory_id,
            subject_id,
            owner_id,
            scope_kind,
            request_id,
            observed_at_ms,
            None,
        )
    }

    pub fn restore_as_checked(
        &mut self,
        memory_id: u128,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        request_id: u128,
        observed_at_ms: u64,
        expected_revision: Option<u64>,
    ) -> Result<bool, MemoryRepositoryError> {
        self.transition(
            memory_id,
            subject_id,
            owner_id,
            scope_kind,
            request_id,
            observed_at_ms,
            "CANDIDATE",
            "MemoryRestored",
            true,
            expected_revision,
        )
    }

    pub fn purge(
        &mut self,
        memory_id: u128,
        owner_id: &str,
        scope_kind: &str,
        request_id: u128,
        observed_at_ms: u64,
    ) -> Result<bool, MemoryRepositoryError> {
        self.transition(
            memory_id,
            owner_id,
            owner_id,
            scope_kind,
            request_id,
            observed_at_ms,
            "PURGED",
            "MemoryPurged",
            false,
            None,
        )
    }

    pub fn purge_as(
        &mut self,
        memory_id: u128,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        request_id: u128,
        observed_at_ms: u64,
    ) -> Result<bool, MemoryRepositoryError> {
        self.purge_as_checked(
            memory_id,
            subject_id,
            owner_id,
            scope_kind,
            request_id,
            observed_at_ms,
            None,
        )
    }

    pub fn purge_as_checked(
        &mut self,
        memory_id: u128,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        request_id: u128,
        observed_at_ms: u64,
        expected_revision: Option<u64>,
    ) -> Result<bool, MemoryRepositoryError> {
        self.transition(
            memory_id,
            subject_id,
            owner_id,
            scope_kind,
            request_id,
            observed_at_ms,
            "PURGED",
            "MemoryPurged",
            false,
            expected_revision,
        )
    }

    fn transition(
        &mut self,
        memory_id: u128,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        request_id: u128,
        observed_at_ms: u64,
        next_lifecycle: &str,
        event_type: &str,
        restore_candidate: bool,
        expected_revision: Option<u64>,
    ) -> Result<bool, MemoryRepositoryError> {
        if memory_id == 0 || request_id == 0 || observed_at_ms == 0 {
            return Err(MemoryRepositoryError::InvalidInput(
                "ids and time must be non-zero",
            ));
        }
        if owner_id.trim().is_empty()
            || owner_id.len() > 256
            || !valid_scope(scope_kind)
            || scope_kind.len() > 64
        {
            return Err(MemoryRepositoryError::InvalidInput("invalid memory scope"));
        }
        let request_hash = hash_request(
            request_id,
            memory_id,
            owner_id,
            scope_kind,
            &format!("{event_type}:{next_lifecycle}"),
        );
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Self::require_access_from(
            &transaction,
            subject_id,
            owner_id,
            scope_kind,
            true,
            observed_at_ms,
        )?;
        if let Some(existing) = transaction
            .query_row(
                "SELECT request_hash FROM memory_events WHERE request_id = ?1",
                params![request_id.to_string()],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?
        {
            if existing.as_slice() != request_hash {
                return Err(MemoryRepositoryError::IdempotencyConflict);
            }
            return Ok(false);
        }
        let current: Option<MemoryStateRow> = transaction
            .query_row(
                "SELECT lifecycle, revision, content_hash, content FROM memory_records
                 WHERE memory_id = ?1 AND owner_id = ?2 AND scope_kind = ?3",
                params![memory_id.to_string(), owner_id, scope_kind],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let Some((current_lifecycle, revision, content_hash, content)) = current else {
            return Err(MemoryRepositoryError::Conflict("memory not found in scope"));
        };
        let revision = parse_u64(revision)?;
        if expected_revision.is_some_and(|expected| expected != revision) {
            return Err(MemoryRepositoryError::Conflict("memory revision conflict"));
        }
        let already_terminal = current_lifecycle == next_lifecycle;
        if next_lifecycle == "TOMBSTONED" && current_lifecycle == "PURGED" {
            return Err(MemoryRepositoryError::Conflict(
                "purged memory cannot be restored by forget",
            ));
        }
        if next_lifecycle == "CANDIDATE" && current_lifecycle != "TOMBSTONED" {
            return Err(MemoryRepositoryError::Conflict(
                "only tombstoned memory can be restored",
            ));
        }
        if already_terminal {
            return Ok(false);
        }
        let next_revision = revision
            .checked_add(1)
            .ok_or(MemoryRepositoryError::Conflict("memory revision overflow"))?;
        let (next_hash, next_content) = if restore_candidate {
            (content_hash, content)
        } else if next_lifecycle == "PURGED" {
            (None, None)
        } else {
            (content_hash, content)
        };
        let event_hash = decode_hash(next_hash.clone())?;
        transaction.execute(
            "UPDATE memory_records
             SET lifecycle = ?1,
                 validation = CASE WHEN ?1 = 'CANDIDATE' THEN 'UNREVIEWED' ELSE validation END,
                 validation_basis = CASE WHEN ?1 = 'CANDIDATE' THEN NULL ELSE validation_basis END,
                 validation_reason = CASE WHEN ?1 = 'CANDIDATE' THEN NULL ELSE validation_reason END,
                 revision = ?2, content_hash = ?3, content = ?4, observed_at_ms = ?5
             WHERE memory_id = ?6 AND owner_id = ?7 AND scope_kind = ?8 AND revision = ?9",
            params![
                next_lifecycle,
                i64::try_from(next_revision)
                    .map_err(|_| MemoryRepositoryError::Conflict("memory revision out of range"))?,
                next_hash.as_deref(),
                next_content,
                i64::try_from(observed_at_ms)
                    .map_err(|_| MemoryRepositoryError::InvalidInput("timestamp out of range"))?,
                memory_id.to_string(),
                owner_id,
                scope_kind,
                i64::try_from(revision)
                    .map_err(|_| MemoryRepositoryError::Conflict("memory revision out of range"))?,
            ],
        )?;
        if next_lifecycle == "PURGED" {
            transaction.execute(
                "DELETE FROM memory_revisions WHERE memory_id = ?1",
                params![memory_id.to_string()],
            )?;
        }
        if matches!(next_lifecycle, "TOMBSTONED" | "PURGED") {
            transaction.execute(
                "DELETE FROM memory_file_relations
                 WHERE memory_id = ?1 AND owner_id = ?2 AND scope_kind = ?3",
                params![memory_id.to_string(), owner_id, scope_kind],
            )?;
        }
        insert_event(
            &transaction,
            memory_id,
            event_type,
            next_revision,
            request_id,
            request_hash,
            event_hash,
            observed_at_ms,
        )?;
        Self::sync_index_in_transaction(&transaction, memory_id, Some(observed_at_ms))?;
        transaction.commit()?;
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_reflection_as(
        &mut self,
        memory_id: u128,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        supporting: bool,
        observed_at_ms: u64,
        code_fingerprint_hex: Option<&str>,
    ) -> Result<MemoryReflectionView, MemoryRepositoryError> {
        self.require_access(subject_id, owner_id, scope_kind, true, observed_at_ms)?;
        if memory_id == 0 || observed_at_ms == 0 {
            return Err(MemoryRepositoryError::InvalidInput(
                "memory_id and observed_at_ms must be non-zero",
            ));
        }
        if let Some(fp) = code_fingerprint_hex {
            if fp.len() > 128 || fp.chars().any(char::is_control) {
                return Err(MemoryRepositoryError::InvalidInput(
                    "invalid code_fingerprint_hex",
                ));
            }
        }
        let exists: Option<String> = self
            .connection
            .query_row(
                "SELECT lifecycle FROM memory_records
                 WHERE memory_id = ?1 AND owner_id = ?2 AND scope_kind = ?3",
                params![memory_id.to_string(), owner_id, scope_kind],
                |row| row.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Err(MemoryRepositoryError::Conflict("memory not found in scope"));
        }

        let sup_inc: i64 = if supporting { 1 } else { 0 };
        let con_inc: i64 = if supporting { 0 } else { 1 };
        let ts_i64 = i64::try_from(observed_at_ms)
            .map_err(|_| MemoryRepositoryError::InvalidInput("timestamp out of range"))?;
        self.connection.execute(
            "INSERT INTO memory_reflections
                (memory_id, owner_id, scope_kind, supporting_count, contradicting_count,
                 last_reflected_at_ms, code_fingerprint_hex)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(memory_id, owner_id, scope_kind) DO UPDATE SET
                supporting_count = supporting_count + excluded.supporting_count,
                contradicting_count = contradicting_count + excluded.contradicting_count,
                last_reflected_at_ms = MAX(last_reflected_at_ms, excluded.last_reflected_at_ms),
                code_fingerprint_hex = COALESCE(excluded.code_fingerprint_hex, memory_reflections.code_fingerprint_hex)",
            params![
                memory_id.to_string(),
                owner_id,
                scope_kind,
                sup_inc,
                con_inc,
                ts_i64,
                code_fingerprint_hex,
            ],
        )?;
        self.get_reflection_as(
            memory_id,
            subject_id,
            owner_id,
            scope_kind,
            observed_at_ms,
            code_fingerprint_hex,
        )?
        .ok_or(MemoryRepositoryError::Conflict(
            "reflection persistence failed",
        ))
    }

    pub fn get_reflection_as(
        &self,
        memory_id: u128,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        now_ms: u64,
        expected_code_fingerprint_hex: Option<&str>,
    ) -> Result<Option<MemoryReflectionView>, MemoryRepositoryError> {
        self.require_access(subject_id, owner_id, scope_kind, false, now_ms.max(1))?;
        let row: Option<(i64, i64, i64, Option<String>, String)> = self
            .connection
            .query_row(
                "SELECT r.supporting_count, r.contradicting_count, r.last_reflected_at_ms,
                        r.code_fingerprint_hex, m.lifecycle
                 FROM memory_reflections r
                 JOIN memory_records m
                   ON m.memory_id = r.memory_id
                  AND m.owner_id = r.owner_id
                  AND m.scope_kind = r.scope_kind
                 WHERE r.memory_id = ?1 AND r.owner_id = ?2 AND r.scope_kind = ?3",
                params![memory_id.to_string(), owner_id, scope_kind],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((sup, con, last_ms, stored_fp, lifecycle)) = row else {
            return Ok(None);
        };
        let supporting_count = u32::try_from(sup).unwrap_or(u32::MAX);
        let contradicting_count = u32::try_from(con).unwrap_or(u32::MAX);
        let last_reflected_at_ms = parse_u64(last_ms)?;
        let base_fidelity = if lifecycle == "ACTIVE" { 0.80 } else { 0.55 };
        let fp_current = match (expected_code_fingerprint_hex, stored_fp.as_deref()) {
            (Some(exp), Some(stored)) => exp == stored,
            _ => true,
        };
        let elapsed_days = (now_ms.saturating_sub(last_reflected_at_ms) as f64) / 86_400_000.0;
        let verdict = crate::memory::fidelity::compute_experiential_reflect_score(
            base_fidelity,
            supporting_count,
            contradicting_count,
            elapsed_days,
            crate::memory::fidelity::HALF_LIFE_DEFAULT_DAYS,
            fp_current,
        );
        Ok(Some(MemoryReflectionView {
            memory_id,
            owner_id: owner_id.to_owned(),
            scope_kind: scope_kind.to_owned(),
            supporting_count,
            contradicting_count,
            last_reflected_at_ms,
            code_fingerprint_hex: stored_fp,
            verdict,
        }))
    }
}

fn insert_event(
    transaction: &Transaction<'_>,
    memory_id: u128,
    event_type: &str,
    revision: u64,
    request_id: u128,
    request_hash: [u8; 32],
    content_hash: Option<[u8; 32]>,
    occurred_at_ms: u64,
) -> Result<(), MemoryRepositoryError> {
    transaction.execute(
        "INSERT INTO memory_events
            (event_id, memory_id, event_type, revision, request_id, request_hash,
             content_hash, occurred_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            format!("{memory_id}:{revision}:{event_type}"),
            memory_id.to_string(),
            event_type,
            i64::try_from(revision)
                .map_err(|_| MemoryRepositoryError::Conflict("memory revision out of range"))?,
            request_id.to_string(),
            request_hash.as_slice(),
            content_hash.as_ref().map(|hash| hash.as_slice()),
            i64::try_from(occurred_at_ms)
                .map_err(|_| MemoryRepositoryError::InvalidInput("timestamp out of range"))?,
        ],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::nudge::MemoryCandidate;
    use tempfile::tempdir;

    const RELATION_TEST_TIME_MS: u64 = 1_700_000_000_000;

    fn link_file(
        repository: &mut MemoryRepository,
        relation_id: u128,
        memory_id: u128,
        subject_id: &str,
        owner_id: &str,
        scope_kind: &str,
        project_id: &str,
        relative_path: &str,
        source_revision: &str,
        source_content_hash: [u8; 32],
        memory_revision: u64,
        memory_content_hash: [u8; 32],
    ) -> Result<MemoryFileRelationView, MemoryRepositoryError> {
        repository.link_file_relation_as(
            relation_id,
            memory_id,
            subject_id,
            owner_id,
            scope_kind,
            project_id,
            relative_path,
            source_revision,
            source_content_hash,
            memory_revision,
            memory_content_hash,
            RELATION_TEST_TIME_MS,
        )
    }

    #[test]
    fn file_relations_are_authorized_project_scoped_and_idempotent() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.db");
        let mut repository = MemoryRepository::open(&path).unwrap();
        let memory = repository
            .capture(
                900,
                "owner-a",
                "USER_PRIVATE",
                "a parser fact",
                RELATION_TEST_TIME_MS,
                9_001,
            )
            .unwrap();
        repository
            .grant_access(
                "reader",
                "owner-a",
                "USER_PRIVATE",
                true,
                false,
                Some(1_900_000_000_000),
                None,
                RELATION_TEST_TIME_MS + 1,
            )
            .unwrap();

        let first = link_file(
            &mut repository,
            9_002,
            900,
            "owner-a",
            "owner-a",
            "USER_PRIVATE",
            "project-a",
            "src/parser.py",
            "rev-a",
            [1; 32],
            1,
            memory.content_hash,
        )
        .unwrap();
        assert_eq!(first.memory_lifecycle, "CANDIDATE");
        assert_eq!(first.memory_validation, "UNREVIEWED");
        assert_eq!(first.project_id, "project-a");
        assert_eq!(first.relative_path, "src/parser.py");
        assert_eq!(first.source_revision, "rev-a");
        assert_eq!(first.source_content_hash, [1; 32]);
        assert_eq!(first.memory_content_hash, memory.content_hash);
        assert!(first.memory_content_current);
        let replay = link_file(
            &mut repository,
            9_002,
            900,
            "owner-a",
            "owner-a",
            "USER_PRIVATE",
            "project-a",
            "src/parser.py",
            "rev-a",
            [1; 32],
            1,
            memory.content_hash,
        )
        .unwrap();
        assert_eq!(replay, first);

        let other_project = link_file(
            &mut repository,
            9_003,
            900,
            "owner-a",
            "owner-a",
            "USER_PRIVATE",
            "project-b",
            "src/parser.py",
            "rev-b",
            [2; 32],
            1,
            memory.content_hash,
        )
        .unwrap();
        assert_ne!(other_project.relation_id, first.relation_id);
        let retry = link_file(
            &mut repository,
            9_004,
            900,
            "owner-a",
            "owner-a",
            "USER_PRIVATE",
            "project-a",
            "src/parser.py",
            "rev-a",
            [1; 32],
            1,
            memory.content_hash,
        )
        .unwrap();
        assert_eq!(retry, first);
        assert!(matches!(
            link_file(
                &mut repository,
                9_010,
                900,
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                "project-a",
                "src/parser.py",
                "rev-new",
                [1; 32],
                1,
                memory.content_hash,
            ),
            Err(MemoryRepositoryError::Conflict(
                "file relation target has different evidence"
            ))
        ));
        assert!(matches!(
            link_file(
                &mut repository,
                9_002,
                900,
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                "project-a",
                "src/parser.py",
                "rev-changed",
                [1; 32],
                1,
                memory.content_hash,
            ),
            Err(MemoryRepositoryError::Conflict(_))
        ));
        assert!(matches!(
            link_file(
                &mut repository,
                9_005,
                900,
                "reader",
                "owner-a",
                "USER_PRIVATE",
                "project-c",
                "src/parser.py",
                "rev-c",
                [3; 32],
                1,
                memory.content_hash,
            ),
            Err(MemoryRepositoryError::PermissionDenied)
        ));
        assert!(matches!(
            link_file(
                &mut repository,
                9_006,
                900,
                "owner-b",
                "owner-b",
                "USER_PRIVATE",
                "project-a",
                "src/parser.py",
                "rev-a",
                [1; 32],
                1,
                memory.content_hash,
            ),
            Err(MemoryRepositoryError::Conflict("memory not found in scope"))
        ));
        assert!(matches!(
            link_file(
                &mut repository,
                9_007,
                900,
                "owner-a",
                "owner-a",
                "PROJECT",
                "project-a",
                "src/parser.py",
                "rev-a",
                [1; 32],
                1,
                memory.content_hash,
            ),
            Err(MemoryRepositoryError::Conflict("memory not found in scope"))
        ));

        let foreign_memory = repository
            .capture(
                906,
                "owner-b",
                "USER_PRIVATE",
                "a private parser fact",
                RELATION_TEST_TIME_MS + 2,
                9_008,
            )
            .unwrap();
        link_file(
            &mut repository,
            9_009,
            906,
            "owner-b",
            "owner-b",
            "USER_PRIVATE",
            "private-project",
            "src/private.py",
            "private-rev",
            [8; 32],
            1,
            foreign_memory.content_hash,
        )
        .unwrap();
        assert!(matches!(
            link_file(
                &mut repository,
                9_009,
                900,
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                "private-project",
                "src/private.py",
                "private-rev",
                [8; 32],
                1,
                memory.content_hash,
            ),
            Err(MemoryRepositoryError::Conflict(
                "file relation identifier conflict"
            ))
        ));

        let listed = repository
            .list_file_relations_as(
                "reader",
                "owner-a",
                "USER_PRIVATE",
                "project-a",
                "src/parser.py",
            )
            .unwrap();
        assert_eq!(listed, vec![first.clone()]);
        assert_eq!(
            repository
                .list_file_relations_as(
                    "reader",
                    "owner-a",
                    "USER_PRIVATE",
                    "project-b",
                    "src/parser.py",
                )
                .unwrap(),
            vec![other_project]
        );
        assert!(matches!(
            repository.list_file_relations_as(
                "unrelated",
                "owner-a",
                "USER_PRIVATE",
                "project-a",
                "src/parser.py",
            ),
            Err(MemoryRepositoryError::PermissionDenied)
        ));
        assert!(matches!(
            repository.unlink_file_relation_as(
                9_002,
                "reader",
                "owner-a",
                "USER_PRIVATE",
                "project-a",
                "src/parser.py",
                RELATION_TEST_TIME_MS + 2,
            ),
            Err(MemoryRepositoryError::PermissionDenied)
        ));
        drop(repository);
        let mut reopened = MemoryRepository::open(path).unwrap();
        assert_eq!(
            reopened
                .list_file_relations_as(
                    "owner-a",
                    "owner-a",
                    "USER_PRIVATE",
                    "project-a",
                    "src/parser.py",
                )
                .unwrap(),
            vec![first]
        );
    }

    #[test]
    fn file_relation_context_query_filters_current_rows_before_limit() {
        let dir = tempdir().unwrap();
        let mut repository = MemoryRepository::open(dir.path().join("state.db")).unwrap();

        repository
            .capture(
                901,
                "owner-a",
                "USER_PRIVATE",
                "unreviewed parser candidate",
                RELATION_TEST_TIME_MS,
                9_101,
            )
            .unwrap();
        let candidate = repository
            .inspect(901, "owner-a", "USER_PRIVATE")
            .unwrap()
            .unwrap();
        link_file(
            &mut repository,
            9_001,
            901,
            "owner-a",
            "owner-a",
            "USER_PRIVATE",
            "project-a",
            "src/parser.py",
            "rev-a",
            [1; 32],
            candidate.revision,
            candidate.content_hash.unwrap(),
        )
        .unwrap();

        repository
            .capture(
                902,
                "owner-a",
                "USER_PRIVATE",
                "accepted parser fact",
                RELATION_TEST_TIME_MS,
                9_102,
            )
            .unwrap();
        let accepted_before_validation = repository
            .inspect(902, "owner-a", "USER_PRIVATE")
            .unwrap()
            .unwrap();
        repository
            .validate(
                902,
                "owner-a",
                "USER_PRIVATE",
                "ACCEPTED",
                Some("confirmed fact"),
                None,
                accepted_before_validation.revision,
                9_103,
                RELATION_TEST_TIME_MS + 1,
            )
            .unwrap();
        let accepted = repository
            .inspect(902, "owner-a", "USER_PRIVATE")
            .unwrap()
            .unwrap();
        link_file(
            &mut repository,
            9_002,
            902,
            "owner-a",
            "owner-a",
            "USER_PRIVATE",
            "project-a",
            "src/parser.py",
            "rev-a",
            [1; 32],
            accepted.revision,
            accepted.content_hash.unwrap(),
        )
        .unwrap();

        repository
            .capture(
                903,
                "owner-a",
                "USER_PRIVATE",
                "accepted fact for an old parser file",
                RELATION_TEST_TIME_MS,
                9_104,
            )
            .unwrap();
        let stale_source_before_validation = repository
            .inspect(903, "owner-a", "USER_PRIVATE")
            .unwrap()
            .unwrap();
        repository
            .validate(
                903,
                "owner-a",
                "USER_PRIVATE",
                "ACCEPTED",
                Some("confirmed fact"),
                None,
                stale_source_before_validation.revision,
                9_105,
                RELATION_TEST_TIME_MS + 1,
            )
            .unwrap();
        let stale_source = repository
            .inspect(903, "owner-a", "USER_PRIVATE")
            .unwrap()
            .unwrap();
        link_file(
            &mut repository,
            9_003,
            903,
            "owner-a",
            "owner-a",
            "USER_PRIVATE",
            "project-a",
            "src/parser.py",
            "rev-old",
            [2; 32],
            stale_source.revision,
            stale_source.content_hash.unwrap(),
        )
        .unwrap();

        let ui_relations = repository
            .list_file_relations_as(
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                "project-a",
                "src/parser.py",
            )
            .unwrap();
        assert_eq!(ui_relations.len(), 3, "UI listing must retain stale rows");

        let context_relations = repository
            .list_current_file_relations_for_context_as(
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                "project-a",
                "src/parser.py",
                &[1; 32],
                1,
            )
            .unwrap();
        assert_eq!(context_relations.len(), 1);
        assert_eq!(context_relations[0].relation_id, 9_002);
        assert_eq!(context_relations[0].memory_id, 902);
        assert_eq!(context_relations[0].source_content_hash, [1; 32]);
        assert!(
            repository
                .list_current_file_relations_for_context_as(
                    "owner-a",
                    "owner-a",
                    "USER_PRIVATE",
                    "project-a",
                    "src/parser.py",
                    &[1; 32],
                    0,
                )
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            repository.list_current_file_relations_for_context_as(
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                "project-a",
                "src/parser.py",
                &[1; 32],
                MAX_FILE_RELATION_CONTEXT_RESULTS + 1,
            ),
            Err(MemoryRepositoryError::InvalidInput(
                "file relation context limit exceeds maximum"
            ))
        ));
        assert!(matches!(
            repository.list_current_file_relations_for_context_as(
                "unrelated",
                "owner-a",
                "USER_PRIVATE",
                "project-a",
                "src/parser.py",
                &[1; 32],
                1,
            ),
            Err(MemoryRepositoryError::PermissionDenied)
        ));
    }

    #[test]
    fn file_relation_history_uses_owner_scoped_keyset_pages_with_stable_ties() {
        let dir = tempdir().unwrap();
        let mut repository = MemoryRepository::open(dir.path().join("state.db")).unwrap();
        let query_plan = {
            let query = format!(
                "EXPLAIN QUERY PLAN {SELECT_MEMORY_FILE_RELATION}
                 WHERE relation.owner_id = ?1 AND relation.scope_kind = ?2
                   AND relation.project_id = ?3 AND relation.relative_path = ?4
                   AND (relation.created_at_ms, length(relation.relation_id), relation.relation_id)
                       > (?5, length(?6), ?6)
                 ORDER BY relation.created_at_ms, length(relation.relation_id), relation.relation_id
                 LIMIT ?7"
            );
            let mut statement = repository.connection.prepare(&query).unwrap();
            statement
                .query_map(
                    params![
                        "owner-a",
                        "USER_PRIVATE",
                        "project-a",
                        "src/parser.py",
                        RELATION_TEST_TIME_MS as i64,
                        "10",
                        3_i64
                    ],
                    |row| row.get::<_, String>(3),
                )
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        assert!(
            query_plan
                .iter()
                .any(|detail| detail.contains("memory_file_relations_owner_target_keyset"))
        );
        assert!(
            !query_plan
                .iter()
                .any(|detail| detail.contains("TEMP B-TREE"))
        );
        let relation_ids = [9_u128, 10, 99, 100, u128::MAX];
        for (index, relation_id) in relation_ids.into_iter().enumerate() {
            let memory_id = 500 + index as u128;
            repository
                .capture(
                    memory_id,
                    "owner-a",
                    "USER_PRIVATE",
                    &format!("memory {index}"),
                    RELATION_TEST_TIME_MS,
                    10_000 + index as u128,
                )
                .unwrap();
            let memory = repository
                .inspect(memory_id, "owner-a", "USER_PRIVATE")
                .unwrap()
                .unwrap();
            link_file(
                &mut repository,
                relation_id,
                memory_id,
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                "project-a",
                "src/parser.py",
                "rev-a",
                [1; 32],
                memory.revision,
                memory.content_hash.unwrap(),
            )
            .unwrap();
        }

        let first = repository
            .list_file_relations_page_as(
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                "project-a",
                "src/parser.py",
                2,
                None,
            )
            .unwrap();
        assert_eq!(
            first
                .relations
                .iter()
                .map(|item| item.relation_id)
                .collect::<Vec<_>>(),
            vec![9, 10]
        );
        assert_eq!(
            first.next_cursor,
            Some(MemoryFileRelationCursor {
                created_at_ms: RELATION_TEST_TIME_MS,
                relation_id: 10,
            })
        );

        let second = repository
            .list_file_relations_page_as(
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                "project-a",
                "src/parser.py",
                2,
                first.next_cursor,
            )
            .unwrap();
        assert_eq!(
            second
                .relations
                .iter()
                .map(|item| item.relation_id)
                .collect::<Vec<_>>(),
            vec![99, 100]
        );
        assert_eq!(second.next_cursor.unwrap().relation_id, 100);

        let final_page = repository
            .list_file_relations_page_as(
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                "project-a",
                "src/parser.py",
                2,
                second.next_cursor,
            )
            .unwrap();
        assert_eq!(
            final_page
                .relations
                .iter()
                .map(|item| item.relation_id)
                .collect::<Vec<_>>(),
            vec![u128::MAX]
        );
        assert!(final_page.next_cursor.is_none());
        assert!(
            repository
                .list_file_relations_page_as(
                    "owner-a",
                    "owner-a",
                    "USER_PRIVATE",
                    "project-a",
                    "src/parser.py",
                    0,
                    None,
                )
                .is_err()
        );
        assert!(
            repository
                .list_file_relations_page_as(
                    "outsider",
                    "owner-a",
                    "USER_PRIVATE",
                    "project-a",
                    "src/parser.py",
                    2,
                    None,
                )
                .is_err()
        );
    }

    #[test]
    fn file_relation_rejects_stale_memory_revision_or_hash() {
        let dir = tempdir().unwrap();
        let mut repository = MemoryRepository::open(dir.path().join("state.db")).unwrap();
        let memory = repository
            .capture(
                901,
                "owner-a",
                "USER_PRIVATE",
                "a parser fact",
                RELATION_TEST_TIME_MS,
                9_011,
            )
            .unwrap();

        assert!(matches!(
            link_file(
                &mut repository,
                9_012,
                901,
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                "project-a",
                "src/parser.py",
                "rev-a",
                [1; 32],
                2,
                memory.content_hash,
            ),
            Err(MemoryRepositoryError::Conflict("memory revision conflict"))
        ));
        assert!(matches!(
            link_file(
                &mut repository,
                9_013,
                901,
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                "project-a",
                "src/parser.py",
                "rev-a",
                [1; 32],
                1,
                [9; 32],
            ),
            Err(MemoryRepositoryError::Conflict(
                "memory content hash conflict"
            ))
        ));
        assert!(
            repository
                .list_file_relations_as(
                    "owner-a",
                    "owner-a",
                    "USER_PRIVATE",
                    "project-a",
                    "src/parser.py",
                )
                .unwrap()
                .is_empty()
        );
        repository
            .validate(
                901,
                "owner-a",
                "USER_PRIVATE",
                "REJECTED",
                None,
                Some("not eligible for file binding"),
                1,
                9_014,
                RELATION_TEST_TIME_MS + 1,
            )
            .unwrap();
        assert!(matches!(
            link_file(
                &mut repository,
                9_015,
                901,
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                "project-a",
                "src/parser.py",
                "rev-a",
                [1; 32],
                2,
                memory.content_hash,
            ),
            Err(MemoryRepositoryError::Conflict(
                "memory is not eligible for a file relation"
            ))
        ));
    }

    #[test]
    fn file_relation_content_correction_marks_stale_and_forget_removes_path_metadata() {
        let dir = tempdir().unwrap();
        let mut repository = MemoryRepository::open(dir.path().join("state.db")).unwrap();
        let memory = repository
            .capture(
                902,
                "owner-a",
                "USER_PRIVATE",
                "the parser accepts 100 items",
                RELATION_TEST_TIME_MS,
                9_021,
            )
            .unwrap();
        link_file(
            &mut repository,
            9_022,
            902,
            "owner-a",
            "owner-a",
            "USER_PRIVATE",
            "project-a",
            "src/parser.py",
            "rev-a",
            [1; 32],
            1,
            memory.content_hash,
        )
        .unwrap();
        repository
            .correct(
                902,
                "owner-a",
                "USER_PRIVATE",
                "the parser accepts 200 items",
                1,
                9_023,
                RELATION_TEST_TIME_MS + 1,
            )
            .unwrap();

        let (corrected_revision, corrected_hash): (i64, Vec<u8>) = repository
            .connection
            .query_row(
                "SELECT revision, content_hash FROM memory_records
                 WHERE memory_id = ?1 AND owner_id = ?2 AND scope_kind = ?3",
                params!["902", "owner-a", "USER_PRIVATE"],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert!(matches!(
            link_file(
                &mut repository,
                9_029,
                902,
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                "project-a",
                "src/parser.py",
                "rev-a",
                [1; 32],
                parse_u64(corrected_revision).unwrap(),
                corrected_hash.try_into().unwrap(),
            ),
            Err(MemoryRepositoryError::Conflict(
                "file relation target has different evidence"
            ))
        ));

        let stale = repository
            .list_file_relations_as(
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                "project-a",
                "src/parser.py",
            )
            .unwrap();
        assert_eq!(stale.len(), 1);
        assert!(!stale[0].memory_content_current);
        assert_eq!(stale[0].memory_revision, 1);
        assert_eq!(stale[0].memory_lifecycle, "CANDIDATE");

        repository
            .forget(
                902,
                "owner-a",
                "USER_PRIVATE",
                9_024,
                RELATION_TEST_TIME_MS + 2,
            )
            .unwrap();
        assert!(
            repository
                .list_file_relations_as(
                    "owner-a",
                    "owner-a",
                    "USER_PRIVATE",
                    "project-a",
                    "src/parser.py",
                )
                .unwrap()
                .is_empty()
        );
        repository
            .purge(
                902,
                "owner-a",
                "USER_PRIVATE",
                9_025,
                RELATION_TEST_TIME_MS + 3,
            )
            .unwrap();
        let purged_memory = repository
            .capture(
                905,
                "owner-a",
                "USER_PRIVATE",
                "another parser fact",
                RELATION_TEST_TIME_MS + 4,
                9_026,
            )
            .unwrap();
        link_file(
            &mut repository,
            9_027,
            905,
            "owner-a",
            "owner-a",
            "USER_PRIVATE",
            "project-a",
            "src/other_parser.py",
            "rev-a",
            [2; 32],
            1,
            purged_memory.content_hash,
        )
        .unwrap();
        repository
            .purge(
                905,
                "owner-a",
                "USER_PRIVATE",
                9_028,
                RELATION_TEST_TIME_MS + 5,
            )
            .unwrap();
        let relation_count: i64 = repository
            .connection
            .query_row("SELECT COUNT(*) FROM memory_file_relations", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(relation_count, 0);
    }

    #[test]
    fn file_relation_unlink_is_bound_to_project_and_relative_path() {
        let dir = tempdir().unwrap();
        let mut repository = MemoryRepository::open(dir.path().join("state.db")).unwrap();
        let memory = repository
            .capture(
                903,
                "owner-a",
                "USER_PRIVATE",
                "a parser fact",
                RELATION_TEST_TIME_MS,
                9_031,
            )
            .unwrap();
        for (relation_id, project_id) in [(9_032, "project-a"), (9_033, "project-b")] {
            link_file(
                &mut repository,
                relation_id,
                903,
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                project_id,
                "src/parser.py",
                "rev-a",
                [1; 32],
                1,
                memory.content_hash,
            )
            .unwrap();
        }

        assert!(
            !repository
                .unlink_file_relation_as(
                    9_033,
                    "owner-a",
                    "owner-a",
                    "USER_PRIVATE",
                    "project-a",
                    "src/parser.py",
                    RELATION_TEST_TIME_MS + 1,
                )
                .unwrap()
        );
        assert!(
            !repository
                .unlink_file_relation_as(
                    9_033,
                    "owner-b",
                    "owner-b",
                    "USER_PRIVATE",
                    "project-b",
                    "src/parser.py",
                    RELATION_TEST_TIME_MS + 1,
                )
                .unwrap()
        );
        assert!(
            !repository
                .unlink_file_relation_as(
                    9_033,
                    "owner-a",
                    "owner-a",
                    "PROJECT",
                    "project-b",
                    "src/parser.py",
                    RELATION_TEST_TIME_MS + 1,
                )
                .unwrap()
        );
        assert!(
            repository
                .unlink_file_relation_as(
                    9_033,
                    "owner-a",
                    "owner-a",
                    "USER_PRIVATE",
                    "project-b",
                    "src/parser.py",
                    RELATION_TEST_TIME_MS + 2,
                )
                .unwrap()
        );
        assert!(
            !repository
                .unlink_file_relation_as(
                    9_033,
                    "owner-a",
                    "owner-a",
                    "USER_PRIVATE",
                    "project-b",
                    "src/parser.py",
                    RELATION_TEST_TIME_MS + 3,
                )
                .unwrap()
        );
        assert_eq!(
            repository
                .list_file_relations_as(
                    "owner-a",
                    "owner-a",
                    "USER_PRIVATE",
                    "project-a",
                    "src/parser.py",
                )
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn file_relation_rejects_non_normalized_or_absolute_paths() {
        let dir = tempdir().unwrap();
        let mut repository = MemoryRepository::open(dir.path().join("state.db")).unwrap();
        let memory = repository
            .capture(
                904,
                "owner-a",
                "USER_PRIVATE",
                "a parser fact",
                RELATION_TEST_TIME_MS,
                9_041,
            )
            .unwrap();

        for (index, path) in [
            "",
            "/src/parser.py",
            "C:/src/parser.py",
            "src/../parser.py",
            "src/./parser.py",
            "src//parser.py",
            "src\\parser.py",
            ".git/config",
            ".aegis/private",
            "src/.GIT/config",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                matches!(
                    link_file(
                        &mut repository,
                        9_050 + index as u128,
                        904,
                        "owner-a",
                        "owner-a",
                        "USER_PRIVATE",
                        "project-a",
                        path,
                        "rev-a",
                        [1; 32],
                        1,
                        memory.content_hash,
                    ),
                    Err(MemoryRepositoryError::InvalidInput(_))
                ),
                "accepted invalid relative path {path:?}"
            );
        }
        assert!(matches!(
            link_file(
                &mut repository,
                9_060,
                904,
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                "",
                "src/parser.py",
                "rev-a",
                [1; 32],
                1,
                memory.content_hash,
            ),
            Err(MemoryRepositoryError::InvalidInput(_))
        ));
        assert!(matches!(
            link_file(
                &mut repository,
                9_063,
                904,
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                &"p".repeat(MAX_FILE_RELATION_PROJECT_ID_BYTES + 1),
                "src/parser.py",
                "rev-a",
                [1; 32],
                1,
                memory.content_hash,
            ),
            Err(MemoryRepositoryError::InvalidInput(_))
        ));
        assert!(matches!(
            link_file(
                &mut repository,
                9_061,
                904,
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                "project-a",
                &"p".repeat(MAX_FILE_RELATION_PATH_BYTES + 1),
                "rev-a",
                [1; 32],
                1,
                memory.content_hash,
            ),
            Err(MemoryRepositoryError::InvalidInput(_))
        ));
        assert!(matches!(
            link_file(
                &mut repository,
                9_062,
                904,
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                "project-a",
                "src/parser.py",
                &"r".repeat(MAX_FILE_RELATION_SOURCE_REVISION_BYTES + 1),
                [1; 32],
                1,
                memory.content_hash,
            ),
            Err(MemoryRepositoryError::InvalidInput(_))
        ));
    }

    #[test]
    fn capture_is_restart_persistent_and_idempotent() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.db");
        let content = "user prefers a local first workflow";
        let first_hash;
        {
            let mut repository = MemoryRepository::open(&path).unwrap();
            let first = repository
                .capture(7, "owner-a", "USER_PRIVATE", content, 1_700_000_000_000, 71)
                .unwrap();
            assert!(first.created);
            first_hash = first.content_hash;
            let replay = repository
                .capture(7, "owner-a", "USER_PRIVATE", content, 1_700_000_000_000, 71)
                .unwrap();
            assert!(!replay.created);
            assert_eq!(replay.content_hash, first_hash);
        }
        let repository = MemoryRepository::open(&path).unwrap();
        let record = repository
            .inspect(7, "owner-a", "USER_PRIVATE")
            .unwrap()
            .unwrap();
        assert_eq!(record.content.as_deref(), Some(content));
        assert_eq!(record.lifecycle, "CANDIDATE");
        assert_eq!(record.revision, 1);
        assert_eq!(record.memory_kind, DEFAULT_MEMORY_KIND);
    }

    #[test]
    fn nudged_candidate_persists_provenance_and_replays_without_activation() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.db");
        let content = "user prefers a bounded local workflow";
        let provenance = MemoryNudgeProvenance {
            source_session_id: 42,
            nudge_id: 77,
            nudge_hash: [9; 32],
            candidate_hash: MemoryCandidate::content_hash_for(content),
            relevance_score_micros: 850_000,
        };
        let mut repository = MemoryRepository::open(&path).unwrap();
        let first = repository
            .capture_nudged_candidate(
                700,
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                DEFAULT_MEMORY_KIND,
                content,
                1_700_000_000_000,
                7_001,
                &provenance,
            )
            .unwrap();
        assert!(first.created);
        let replay = repository
            .capture_nudged_candidate(
                700,
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                DEFAULT_MEMORY_KIND,
                content,
                1_700_000_000_000,
                7_001,
                &provenance,
            )
            .unwrap();
        assert!(!replay.created);

        let record = repository
            .inspect(700, "owner-a", "USER_PRIVATE")
            .unwrap()
            .unwrap();
        assert_eq!(record.lifecycle, "CANDIDATE");
        assert_eq!(record.validation, "UNREVIEWED");
        assert_eq!(record.source_session_id, Some(42));
        assert_eq!(record.nudge_id, Some(77));
        assert_eq!(record.nudge_hash, Some([9; 32]));
        assert_eq!(record.candidate_hash, Some(provenance.candidate_hash));
        assert_eq!(record.relevance_score_micros, Some(850_000));

        let results = repository
            .search_candidates("bounded local", "owner-a", "USER_PRIVATE", 5)
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].source_session_id, Some(42));
        assert_eq!(results[0].lifecycle, "CANDIDATE");
    }

    #[test]
    fn semantic_memory_kind_is_explicit_and_physical_kinds_are_rejected() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.db");
        let mut repository = MemoryRepository::open(&path).unwrap();
        for (offset, kind) in [
            "USER_ASSERTION",
            "USER_PREFERENCE",
            "USER_WORKFLOW",
            "PROCEDURAL_SKILL",
        ]
        .into_iter()
        .enumerate()
        {
            let memory_id = 70 + offset as u128;
            repository
                .capture_with_kind_as(
                    memory_id,
                    "owner-a",
                    "owner-a",
                    "USER_PRIVATE",
                    kind,
                    "user prefers local first",
                    1_700_000_000_000 + offset as u64,
                    701 + offset as u128,
                )
                .unwrap();
            let record = repository
                .inspect(memory_id, "owner-a", "USER_PRIVATE")
                .unwrap()
                .unwrap();
            assert_eq!(record.memory_kind, kind);
        }
        assert!(matches!(
            repository.capture_with_kind_as(
                79,
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                "PHYSICAL_ARTIFACT",
                "must fail",
                1_700_000_000_010,
                710,
            ),
            Err(MemoryRepositoryError::InvalidInput("invalid memory_kind"))
        ));
    }

    #[test]
    fn scope_and_forget_are_enforced() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.db");
        let mut repository = MemoryRepository::open(&path).unwrap();
        repository
            .capture(
                8,
                "owner-a",
                "USER_PRIVATE",
                "private fact",
                1_700_000_000_000,
                81,
            )
            .unwrap();
        assert!(
            repository
                .inspect(8, "owner-b", "USER_PRIVATE")
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            repository.forget_as_checked(
                8,
                "owner-a",
                "owner-a",
                "USER_PRIVATE",
                82,
                1_700_000_000_001,
                Some(2),
            ),
            Err(MemoryRepositoryError::Conflict("memory revision conflict"))
        ));
        assert!(
            repository
                .forget(8, "owner-a", "USER_PRIVATE", 82, 1_700_000_000_001)
                .unwrap()
        );
        let record = repository
            .inspect(8, "owner-a", "USER_PRIVATE")
            .unwrap()
            .unwrap();
        assert_eq!(record.lifecycle, "TOMBSTONED");
        assert!(!record.content.is_none());
        assert!(
            repository
                .restore(8, "owner-a", "USER_PRIVATE", 83, 1_700_000_000_002)
                .unwrap()
        );
        assert_eq!(
            repository
                .inspect(8, "owner-a", "USER_PRIVATE")
                .unwrap()
                .unwrap()
                .lifecycle,
            "CANDIDATE"
        );
        assert!(
            repository
                .purge(8, "owner-a", "USER_PRIVATE", 84, 1_700_000_000_003)
                .unwrap()
        );
        let purged = repository
            .inspect(8, "owner-a", "USER_PRIVATE")
            .unwrap()
            .unwrap();
        assert_eq!(purged.lifecycle, "PURGED");
        assert!(purged.content.is_none());
        assert!(purged.content_hash.is_none());
    }

    #[test]
    fn correction_requires_current_revision_and_preserves_history() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.db");
        let mut repository = MemoryRepository::open(&path).unwrap();
        repository
            .capture(
                9,
                "owner-a",
                "USER_PRIVATE",
                "old fact",
                1_700_000_000_000,
                91,
            )
            .unwrap();
        assert!(matches!(
            repository.grant_access_as(
                "other-profile",
                "agent-1",
                "owner-a",
                "USER_PRIVATE",
                true,
                false,
                None,
                None,
                1_700_000_000_001,
            ),
            Err(MemoryRepositoryError::PermissionDenied)
        ));
        assert_eq!(
            repository
                .correct(
                    9,
                    "owner-a",
                    "USER_PRIVATE",
                    "new fact",
                    1,
                    92,
                    1_700_000_000_001,
                )
                .unwrap(),
            2
        );
        assert!(
            repository
                .correct(
                    9,
                    "owner-a",
                    "USER_PRIVATE",
                    "stale correction",
                    1,
                    93,
                    1_700_000_000_002,
                )
                .is_err()
        );
        let current = repository
            .inspect(9, "owner-a", "USER_PRIVATE")
            .unwrap()
            .unwrap();
        assert_eq!(current.content.as_deref(), Some("new fact"));
        assert_eq!(current.revision, 2);
    }

    #[test]
    fn candidate_search_excludes_other_scopes_and_tombstones() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.db");
        let mut repository = MemoryRepository::open(&path).unwrap();
        repository
            .capture(
                10,
                "owner-a",
                "USER_PRIVATE",
                "provider preference fact",
                1_700_000_000_000,
                101,
            )
            .unwrap();
        repository
            .capture(
                11,
                "owner-b",
                "USER_PRIVATE",
                "provider preference fact",
                1_700_000_000_001,
                102,
            )
            .unwrap();
        assert_eq!(
            repository
                .search_candidates("provider preference", "owner-a", "USER_PRIVATE", 5)
                .unwrap()
                .len(),
            1
        );
        repository
            .forget(10, "owner-a", "USER_PRIVATE", 103, 1_700_000_000_002)
            .unwrap();
        assert!(
            repository
                .search_candidates("provider preference", "owner-a", "USER_PRIVATE", 5)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn online_backup_reopens_with_memory_content() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("state.db");
        let backup = dir.path().join("backup.db");
        let mut repository = MemoryRepository::open(&source).unwrap();
        repository
            .capture(
                14,
                "owner-a",
                "USER_PRIVATE",
                "backup source",
                1_700_000_000_000,
                141,
            )
            .unwrap();
        repository.backup_to(&backup).unwrap();
        let restored = MemoryRepository::open(&backup).unwrap();
        assert_eq!(
            restored
                .inspect(14, "owner-a", "USER_PRIVATE")
                .unwrap()
                .unwrap()
                .content
                .as_deref(),
            Some("backup source")
        );
    }

    #[test]
    fn pending_index_rebuilds_after_source_commit() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.db");
        {
            let mut repository = MemoryRepository::open(&path).unwrap();
            repository
                .capture(
                    15,
                    "owner-a",
                    "USER_PRIVATE",
                    "rebuild after crash",
                    1_700_000_000_000,
                    151,
                )
                .unwrap();
            repository
                .connection
                .execute("DELETE FROM memory_records_fts WHERE memory_id = '15'", [])
                .unwrap();
            repository
                .connection
                .execute(
                    "INSERT INTO memory_index_dirty (memory_id, generation, operation)
                     VALUES ('15', 99, 'crash_recovery')",
                    [],
                )
                .unwrap();
        }
        let reopened = MemoryRepository::open(&path).unwrap();
        assert_eq!(
            reopened
                .search_candidates("rebuild crash", "owner-a", "USER_PRIVATE", 5)
                .unwrap()
                .len(),
            1
        );
        let dirty: i64 = reopened
            .connection
            .query_row("SELECT COUNT(*) FROM memory_index_dirty", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(dirty, 0);
    }

    #[test]
    fn grants_separate_subject_from_memory_owner_and_revoke_access() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.db");
        let mut repository = MemoryRepository::open(&path).unwrap();
        repository
            .capture(
                16,
                "owner-a",
                "USER_PRIVATE",
                "grant visible fact",
                1_700_000_000_000,
                161,
            )
            .unwrap();
        assert_eq!(
            repository
                .grant_access(
                    "agent-1",
                    "owner-a",
                    "USER_PRIVATE",
                    true,
                    false,
                    Some(1_900_000_000_000),
                    None,
                    1_700_000_000_001,
                )
                .unwrap(),
            1
        );
        assert!(
            repository
                .inspect_as(16, "agent-1", "owner-a", "USER_PRIVATE")
                .unwrap()
                .is_some()
        );
        assert!(matches!(
            repository.capture_as(
                17,
                "agent-1",
                "owner-a",
                "USER_PRIVATE",
                "agent write denied",
                1_700_000_000_002,
                171,
            ),
            Err(MemoryRepositoryError::PermissionDenied)
        ));
        assert_eq!(
            repository
                .revoke_access("agent-1", "owner-a", "USER_PRIVATE", 1, 1_700_000_000_003,)
                .unwrap(),
            2
        );
        assert!(matches!(
            repository.inspect_as(16, "agent-1", "owner-a", "USER_PRIVATE"),
            Err(MemoryRepositoryError::PermissionDenied)
        ));
    }

    #[test]
    fn validation_controls_lifecycle_basis_and_search_projection() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.db");
        let mut repository = MemoryRepository::open(&path).unwrap();
        repository
            .capture(
                18,
                "owner-a",
                "USER_PRIVATE",
                "verified local preference",
                1_700_000_000_000,
                181,
            )
            .unwrap();
        assert_eq!(
            repository
                .validate(
                    18,
                    "owner-a",
                    "USER_PRIVATE",
                    "ACCEPTED",
                    Some("explicit user statement"),
                    None,
                    1,
                    182,
                    1_700_000_000_001,
                )
                .unwrap(),
            2
        );
        let accepted = repository
            .inspect(18, "owner-a", "USER_PRIVATE")
            .unwrap()
            .unwrap();
        assert_eq!(accepted.lifecycle, "ACTIVE");
        assert_eq!(accepted.validation, "ACCEPTED");
        assert_eq!(
            accepted.validation_basis.as_deref(),
            Some("explicit user statement")
        );
        assert!(accepted.validation_reason.is_none());
        assert_eq!(
            repository
                .search_candidates("verified local", "owner-a", "USER_PRIVATE", 5)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            repository
                .validate(
                    18,
                    "owner-a",
                    "USER_PRIVATE",
                    "ACCEPTED",
                    Some("explicit user statement"),
                    None,
                    1,
                    182,
                    1_700_000_000_001,
                )
                .unwrap(),
            2
        );
        assert!(matches!(
            repository.validate(
                18,
                "owner-a",
                "USER_PRIVATE",
                "REJECTED",
                None,
                Some("stale evidence"),
                1,
                183,
                1_700_000_000_002,
            ),
            Err(MemoryRepositoryError::Conflict("memory revision conflict"))
        ));
        assert_eq!(
            repository
                .validate(
                    18,
                    "owner-a",
                    "USER_PRIVATE",
                    "REJECTED",
                    None,
                    Some("stale evidence"),
                    2,
                    184,
                    1_700_000_000_003,
                )
                .unwrap(),
            3
        );
        let rejected = repository
            .inspect(18, "owner-a", "USER_PRIVATE")
            .unwrap()
            .unwrap();
        assert_eq!(rejected.lifecycle, "CANDIDATE");
        assert_eq!(rejected.validation, "REJECTED");
        assert!(rejected.validation_basis.is_none());
        assert_eq!(
            rejected.validation_reason.as_deref(),
            Some("stale evidence")
        );
        assert!(
            repository
                .search_candidates("verified local", "owner-a", "USER_PRIVATE", 5)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn forgotten_memory_cannot_be_recaptured_under_same_id() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.db");
        let mut repository = MemoryRepository::open(&path).unwrap();
        repository
            .capture(
                19,
                "owner-a",
                "USER_PRIVATE",
                "forget me",
                1_700_000_000_000,
                191,
            )
            .unwrap();
        repository
            .forget(19, "owner-a", "USER_PRIVATE", 192, 1_700_000_000_001)
            .unwrap();
        assert!(matches!(
            repository.capture(
                19,
                "owner-a",
                "USER_PRIVATE",
                "new text",
                1_700_000_000_002,
                193,
            ),
            Err(MemoryRepositoryError::Conflict(
                "forgotten memory cannot be recaptured"
            ))
        ));
    }

    #[test]
    fn search_candidates_matches_natural_language_prompts_via_bm25_fallback() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.db");
        let mut repository = MemoryRepository::open(&path).unwrap();
        repository
            .capture(
                20,
                "owner-a",
                "USER_PRIVATE",
                "PostgreSQL connection pool max_connections is 32",
                1_700_000_000_000,
                201,
            )
            .unwrap();
        repository
            .validate(
                20,
                "owner-a",
                "USER_PRIVATE",
                "ACCEPTED",
                Some("USER_CONFIRMED"),
                None,
                1,
                202,
                1_700_000_000_001,
            )
            .unwrap();

        let results = repository
            .search_candidates(
                "What should we set PostgreSQL max_connections to during deployment?",
                "owner-a",
                "USER_PRIVATE",
                5,
            )
            .unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].memory_id, 20);
        assert_eq!(results[0].lifecycle, "ACTIVE");
    }

    #[test]
    fn hypergraph_sqlite_persistence_and_checkpoint_required_wipe_guard() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("hg.db");
        let backup_path = dir.path().join("hg.backup.db");
        let guard_path = dir.path().join("hg.checkpoint.json");

        let mut repo = MemoryRepository::open(&db_path).unwrap();
        let mut hg = crate::memory::hypergraph::MemoryHypergraph::new();
        let mut n1 = crate::memory::hypergraph::HyperNode::new(
            101,
            "MemoryHypergraph",
            crate::memory::hypergraph::HyperNodeKind::Symbol,
        );
        n1.source_file = Some("core/rust/src/memory/hypergraph.rs".to_string());
        let n2 = crate::memory::hypergraph::HyperNode::new(
            102,
            "CsrLsmEngine",
            crate::memory::hypergraph::HyperNodeKind::Symbol,
        );
        hg.upsert_node(n1).unwrap();
        hg.upsert_node(n2).unwrap();
        hg.upsert_hyperedge(crate::memory::hypergraph::HyperEdge::binary(
            201,
            101,
            102,
            "uses",
            crate::memory::frame::EdgeProvenance::Extracted,
            1.0,
            1.0,
            10,
        ))
        .unwrap();
        let mut manifest = std::collections::BTreeMap::new();
        manifest.insert(
            "core/rust/src/memory/hypergraph.rs".to_string(),
            crate::memory::ast_extract::FileManifestEntry {
                relative_path: "core/rust/src/memory/hypergraph.rs".to_string(),
                mtime_ns: 42,
                size_bytes: 128,
                blake3_hex: "aa".repeat(32),
                extractor_ver: 1,
            },
        );

        repo.save_hypergraph_state(&hg, &manifest).unwrap();
        let digest = repo
            .backup_with_checkpoint_guard(&backup_path, &guard_path)
            .unwrap();
        assert_eq!(digest.len(), 64);
        assert!(repo.verify_checkpoint_wipe_guard(&guard_path).is_ok());

        let (loaded, loaded_manifest) = repo.load_hypergraph_state().unwrap();
        assert_eq!(loaded.node_count(), 2);
        assert_eq!(loaded.hyperedge_count(), 1);
        assert_eq!(loaded_manifest.len(), 1);

        // Simulate catastrophic primary DB wipe -> fail closed with CHECKPOINT_REQUIRED
        drop(repo);
        fs::remove_file(&db_path).unwrap();
        let fresh_repo = MemoryRepository::open(&db_path).unwrap();
        assert!(matches!(
            fresh_repo.verify_checkpoint_wipe_guard(&guard_path),
            Err(MemoryRepositoryError::Conflict(msg)) if msg.contains("CHECKPOINT_REQUIRED")
        ));
    }

    #[test]
    fn hypergraph_incremental_save_and_reflections_dead_ends_roundtrip() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("hg_inc.db");
        let mut repo = MemoryRepository::open(&db_path).unwrap();
        let mut hg = crate::memory::hypergraph::MemoryHypergraph::new();

        let mut a = crate::memory::hypergraph::HyperNode::new(
            10,
            "AuthCore",
            crate::memory::hypergraph::HyperNodeKind::Symbol,
        );
        a.source_file = Some("src/a.rs".to_string());
        let mut b = crate::memory::hypergraph::HyperNode::new(
            20,
            "GatewayClient",
            crate::memory::hypergraph::HyperNodeKind::Symbol,
        );
        b.source_file = Some("src/b.rs".to_string());
        hg.upsert_node(a).unwrap();
        hg.upsert_node(b).unwrap();
        hg.upsert_hyperedge(crate::memory::hypergraph::HyperEdge::binary(
            100,
            20,
            10,
            "calls",
            crate::memory::frame::EdgeProvenance::Extracted,
            1.0,
            1.0,
            5,
        ))
        .unwrap();
        hg.record_reflect_outcome(10, true, 1_000, None).unwrap();
        hg.record_reflect_outcome(10, true, 1_001, None).unwrap();
        hg.record_dead_end("unrelated noise query", 20, 1_002)
            .unwrap();

        let mut manifest = std::collections::BTreeMap::new();
        for f in ["src/a.rs", "src/b.rs"] {
            manifest.insert(
                f.to_string(),
                crate::memory::ast_extract::FileManifestEntry {
                    relative_path: f.to_string(),
                    mtime_ns: 1,
                    size_bytes: 10,
                    blake3_hex: "11".repeat(32),
                    extractor_ver: 1,
                },
            );
        }
        repo.save_hypergraph_state(&hg, &manifest).unwrap();

        // Update only src/a.rs incrementally while keeping src/b.rs and incoming cross-file edge
        let mut a2 = crate::memory::hypergraph::HyperNode::new(
            10,
            "AuthCoreV2",
            crate::memory::hypergraph::HyperNodeKind::Symbol,
        );
        a2.source_file = Some("src/a.rs".to_string());
        hg.upsert_node(a2).unwrap();
        repo.save_hypergraph_incremental(&["src/a.rs".to_string()], &[], &hg, &manifest)
            .unwrap();
        drop(repo);

        let reopened = MemoryRepository::open(&db_path).unwrap();
        let (loaded, loaded_manifest) = reopened.load_hypergraph_state().unwrap();
        assert_eq!(loaded.node_count(), 2);
        assert_eq!(loaded.get_node(10).unwrap().label, "AuthCoreV2");
        assert_eq!(loaded.hyperedge_count(), 1);
        assert_eq!(loaded_manifest.len(), 2);
        let verdict = loaded.evaluate_node_reflect(10, 1_010);
        assert_eq!(verdict.corroboration_count, 2);
        assert!(loaded.is_dead_end_for_query("unrelated noise query", 20, 1_010));
    }

    #[test]
    fn hypergraph_edge_targets_backfill_and_indexed_dangling_scrub_preserve_survivors() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("hg_targets_idx.db");
        let mut repo = MemoryRepository::open(&db_path).unwrap();
        let mut hg = crate::memory::hypergraph::MemoryHypergraph::new();

        let mut survivor = crate::memory::hypergraph::HyperNode::new(
            10,
            "AuthCore",
            crate::memory::hypergraph::HyperNodeKind::Symbol,
        );
        survivor.source_file = Some("src/a.rs".to_string());
        let mut doomed = crate::memory::hypergraph::HyperNode::new(
            11,
            "LegacyHelper",
            crate::memory::hypergraph::HyperNodeKind::Symbol,
        );
        doomed.source_file = Some("src/a.rs".to_string());
        let mut caller = crate::memory::hypergraph::HyperNode::new(
            20,
            "GatewayClient",
            crate::memory::hypergraph::HyperNodeKind::Symbol,
        );
        caller.source_file = Some("src/b.rs".to_string());
        for node in [survivor, doomed, caller] {
            hg.upsert_node(node).unwrap();
        }
        // Surviving incoming cross-file edge: 20 -> 10
        hg.upsert_hyperedge(crate::memory::hypergraph::HyperEdge::binary(
            100,
            20,
            10,
            "calls",
            crate::memory::frame::EdgeProvenance::Extracted,
            1.0,
            1.0,
            5,
        ))
        .unwrap();
        // Dangling incoming cross-file edge once node 11 is deleted: 20 -> 11
        hg.upsert_hyperedge(crate::memory::hypergraph::HyperEdge::binary(
            101,
            20,
            11,
            "calls",
            crate::memory::frame::EdgeProvenance::Extracted,
            1.0,
            1.0,
            5,
        ))
        .unwrap();

        let mut manifest = std::collections::BTreeMap::new();
        for f in ["src/a.rs", "src/b.rs"] {
            manifest.insert(
                f.to_string(),
                crate::memory::ast_extract::FileManifestEntry {
                    relative_path: f.to_string(),
                    mtime_ns: 1,
                    size_bytes: 10,
                    blake3_hex: "22".repeat(32),
                    extractor_ver: 1,
                },
            );
        }
        repo.save_hypergraph_state(&hg, &manifest).unwrap();

        // Simulate a legacy DB that has `hypergraph_edges` populated while `hypergraph_edge_targets` is empty
        repo.connection
            .execute("DELETE FROM hypergraph_edge_targets", [])
            .unwrap();
        drop(repo);

        // Reopening must idempotently backfill `hypergraph_edge_targets`
        let mut repo = MemoryRepository::open(&db_path).unwrap();
        let backfilled_rows: i64 = repo
            .connection
            .query_row("SELECT COUNT(*) FROM hypergraph_edge_targets", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(backfilled_rows, 2);

        // Verify query plan uses primary key index on `hypergraph_edge_targets` (no full table scan)
        let plan: String = repo
            .connection
            .query_row(
                "EXPLAIN QUERY PLAN SELECT hyperedge_id FROM hypergraph_edge_targets WHERE target_id = '11'",
                [],
                |r| r.get(3),
            )
            .unwrap();
        assert!(
            plan.contains("SEARCH") && plan.contains("hypergraph_edge_targets"),
            "expected indexed SEARCH plan, got: {plan}"
        );

        // Edit src/a.rs: keep node 10, remove node 11
        let mut survivor_v2 = crate::memory::hypergraph::HyperNode::new(
            10,
            "AuthCore",
            crate::memory::hypergraph::HyperNodeKind::Symbol,
        );
        survivor_v2.source_file = Some("src/a.rs".to_string());
        hg.replace_file_subgraph("src/a.rs", &[survivor_v2], &[])
            .unwrap();
        repo.save_hypergraph_incremental(&["src/a.rs".to_string()], &[], &hg, &manifest)
            .unwrap();

        let remaining_target_rows: i64 = repo
            .connection
            .query_row("SELECT COUNT(*) FROM hypergraph_edge_targets", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(remaining_target_rows, 1);
        drop(repo);

        // Reopen and confirm 100% preservation of edge 100 and 100% scrubbing of dangling edge 101
        let reopened = MemoryRepository::open(&db_path).unwrap();
        let (loaded, _) = reopened.load_hypergraph_state().unwrap();
        assert_eq!(loaded.node_count(), 2);
        assert!(loaded.get_node(10).is_some());
        assert!(loaded.get_node(11).is_none());
        assert_eq!(loaded.hyperedge_count(), 1);
        assert!(loaded.get_hyperedge(100).is_some());
        assert!(loaded.get_hyperedge(101).is_none());
    }

    #[test]
    fn incremental_save_scrubs_multisource_hyperedges_orphan_reflections_and_tracks_node_moves() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("hg_multi_src.db");
        let mut repo = MemoryRepository::open(&db_path).unwrap();
        let mut hg = crate::memory::hypergraph::MemoryHypergraph::new();

        let mk_node = |id: u128, label: &str, sf: &str| {
            let mut n = crate::memory::hypergraph::HyperNode::new(
                id,
                label,
                crate::memory::hypergraph::HyperNodeKind::Symbol,
            );
            n.source_file = Some(sf.to_string());
            n
        };
        for n in [
            mk_node(10, "PrimarySrc", "src/a.rs"),
            mk_node(20, "SecondarySrc", "src/b.rs"),
            mk_node(21, "MoverSym", "src/a.rs"),
            mk_node(30, "TargetSym", "src/c.rs"),
        ] {
            hg.upsert_node(n).unwrap();
        }
        hg.upsert_hyperedge(crate::memory::hypergraph::HyperEdge {
            hyperedge_id: 500,
            relation: "co_validates".to_string(),
            sources: vec![10, 20],
            targets: vec![30],
            provenance: crate::memory::frame::EdgeProvenance::Extracted,
            confidence: 1.0,
            weight: 1.0,
            valid_from_ms: 10,
            invalidated_at_ms: None,
            code_fingerprint: None,
            source_location: None,
            source_revision: None,
        })
        .unwrap();
        hg.record_reflect_outcome(20, true, 100, None).unwrap();
        hg.record_dead_end("stale query", 20, 101).unwrap();

        let mut manifest = std::collections::BTreeMap::new();
        for f in ["src/a.rs", "src/b.rs", "src/c.rs"] {
            manifest.insert(
                f.to_string(),
                crate::memory::ast_extract::FileManifestEntry {
                    relative_path: f.to_string(),
                    mtime_ns: 1,
                    size_bytes: 10,
                    blake3_hex: "33".repeat(32),
                    extractor_ver: 1,
                },
            );
        }
        repo.save_hypergraph_state(&hg, &manifest).unwrap();

        // Simulate legacy DB before extra_sources migration
        repo.connection
            .execute("DELETE FROM hypergraph_edge_extra_sources", [])
            .unwrap();
        repo.connection
            .execute(
                "DELETE FROM memory_index_state WHERE index_name = 'hypergraph_edge_extra_sources'",
                [],
            )
            .unwrap();
        drop(repo);

        // Reopen must backfill hypergraph_edge_extra_sources for secondary source 20
        let mut repo = MemoryRepository::open(&db_path).unwrap();
        let extra_rows: i64 = repo
            .connection
            .query_row(
                "SELECT COUNT(*) FROM hypergraph_edge_extra_sources",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(extra_rows, 1);

        // Edit src/b.rs deleting SecondarySrc (node 20) while src/a.rs is untouched -> edge 500 & reflections/dead-ends must be scrubbed!
        hg.replace_file_subgraph("src/b.rs", &[], &[]).unwrap();
        repo.save_hypergraph_incremental(&["src/b.rs".to_string()], &[], &hg, &manifest)
            .unwrap();

        let edges_left: i64 = repo
            .connection
            .query_row("SELECT COUNT(*) FROM hypergraph_edges", [], |r| r.get(0))
            .unwrap();
        let targets_left: i64 = repo
            .connection
            .query_row("SELECT COUNT(*) FROM hypergraph_edge_targets", [], |r| {
                r.get(0)
            })
            .unwrap();
        let extra_left: i64 = repo
            .connection
            .query_row(
                "SELECT COUNT(*) FROM hypergraph_edge_extra_sources",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let refs_left: i64 = repo
            .connection
            .query_row("SELECT COUNT(*) FROM hypergraph_reflections", [], |r| {
                r.get(0)
            })
            .unwrap();
        let de_left: i64 = repo
            .connection
            .query_row("SELECT COUNT(*) FROM hypergraph_dead_ends", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(edges_left, 0, "multi-source ghost edge must be deleted");
        assert_eq!(targets_left, 0, "orphan edge targets must be deleted");
        assert_eq!(extra_left, 0, "orphan extra sources must be deleted");
        assert_eq!(refs_left, 0, "orphan reflection row must be deleted");
        assert_eq!(de_left, 0, "orphan dead-end row must be deleted");

        // Move node 21 from src/a.rs to src/b.rs in a multi-file changed_files batch
        let moved = mk_node(21, "MoverSym", "src/b.rs");
        hg.upsert_node(moved).unwrap();
        repo.save_hypergraph_incremental(
            &["src/a.rs".to_string(), "src/b.rs".to_string()],
            &[],
            &hg,
            &manifest,
        )
        .unwrap();
        let stored_sf: Option<String> = repo
            .connection
            .query_row(
                "SELECT source_file FROM hypergraph_nodes WHERE node_id = '21'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stored_sf.as_deref(), Some("src/b.rs"));
    }

    #[test]
    fn expired_delegate_cannot_self_renew_or_write_via_backdated_timestamps() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.db");
        let mut repository = MemoryRepository::open(&path).unwrap();
        repository
            .capture(
                901,
                "alice",
                "USER_PRIVATE",
                "alice private secret token",
                1_700_000_000_000,
                9010,
            )
            .unwrap();
        // Grant bob temporary write access already expired relative to authoritative wall clock.
        let rev = repository
            .grant_access(
                "bob",
                "alice",
                "USER_PRIVATE",
                true,
                true,
                Some(1_700_000_001_000),
                None,
                1_700_000_000_100,
            )
            .unwrap();
        assert_eq!(rev, 1);

        // Control: read/search denied because grant is expired.
        assert!(matches!(
            repository.inspect_as(901, "bob", "alice", "USER_PRIVATE"),
            Err(MemoryRepositoryError::PermissionDenied)
        ));

        // SEC-L0-004 exploit attempt: backdated updated_at_ms=1 trying to mint permanent self-grant.
        assert!(matches!(
            repository.grant_access_as(
                "bob",
                "bob",
                "alice",
                "USER_PRIVATE",
                true,
                true,
                None,
                None,
                1,
            ),
            Err(MemoryRepositoryError::PermissionDenied)
        ));

        // Backdated writes across capture_as / record_reflection_as must also fail closed.
        assert!(matches!(
            repository.capture_as(902, "bob", "alice", "USER_PRIVATE", "forged write", 1, 9020,),
            Err(MemoryRepositoryError::PermissionDenied)
        ));
        assert!(matches!(
            repository.record_reflection_as(901, "bob", "alice", "USER_PRIVATE", true, 1, None),
            Err(MemoryRepositoryError::PermissionDenied)
        ));

        // Active bounded delegate still cannot self-renew or delegate beyond its own expiry.
        let far_future = current_time_ms().saturating_add(3_600_000);
        repository
            .grant_access(
                "bob",
                "alice",
                "USER_PRIVATE",
                true,
                true,
                Some(far_future),
                Some(1),
                current_time_ms(),
            )
            .unwrap();
        assert!(matches!(
            repository.grant_access_as(
                "bob",
                "bob",
                "alice",
                "USER_PRIVATE",
                true,
                true,
                None,
                None,
                current_time_ms(),
            ),
            Err(MemoryRepositoryError::PermissionDenied)
        ));
        assert!(matches!(
            repository.grant_access_as(
                "bob",
                "charlie",
                "alice",
                "USER_PRIVATE",
                true,
                false,
                Some(far_future.saturating_add(60_000)),
                None,
                current_time_ms(),
            ),
            Err(MemoryRepositoryError::PermissionDenied)
        ));
    }

    #[test]
    fn load_hypergraph_state_fails_closed_on_corrupt_provenance() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("corrupt_hg.db");
        let mut repo = MemoryRepository::open(&db_path).unwrap();
        let mut graph = crate::memory::hypergraph::MemoryHypergraph::new();
        graph
            .upsert_node(crate::memory::hypergraph::HyperNode::new(
                1,
                "A",
                crate::memory::hypergraph::HyperNodeKind::Concept,
            ))
            .unwrap();
        graph
            .upsert_node(crate::memory::hypergraph::HyperNode::new(
                2,
                "B",
                crate::memory::hypergraph::HyperNodeKind::Concept,
            ))
            .unwrap();
        graph
            .upsert_hyperedge(crate::memory::hypergraph::HyperEdge {
                hyperedge_id: 10,
                relation: "rel".to_string(),
                sources: vec![1],
                targets: vec![2],
                provenance: crate::memory::frame::EdgeProvenance::Inferred,
                confidence: 0.7,
                weight: 0.8,
                valid_from_ms: 1,
                invalidated_at_ms: None,
                code_fingerprint: None,
                source_location: None,
                source_revision: None,
            })
            .unwrap();
        repo.save_hypergraph_state(&graph, &std::collections::BTreeMap::new())
            .unwrap();
        repo.connection
            .execute("UPDATE hypergraph_edges SET provenance = 'CORRUPT'", [])
            .unwrap();
        assert!(matches!(
            repo.load_hypergraph_state(),
            Err(MemoryRepositoryError::Conflict(_))
        ));
    }
}
