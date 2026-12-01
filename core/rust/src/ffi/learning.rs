//! Learning-loop and session-index PyO3 bindings.
//!
//! The parent facade re-exports these functions to preserve the Python ABI.

use super::{
    get_memory_repository, get_session_index, get_session_ledger, hex32, py_safe,
    session_profile_id,
};
use crate::memory::MemoryNudgeProvenance;
use crate::memory::nudge::{MAX_MEMORY_CANDIDATE_BYTES, MemoryCandidate, MemoryNudgeSystem};
use crate::memory::repository::{
    DEFAULT_MEMORY_KIND, MAX_FILE_RELATION_CONTEXT_RESULTS, MAX_FILE_RELATION_PAGE_SIZE,
    MemoryFileRelationCursor,
};
use blake3::Hasher;
use pyo3::prelude::*;
use std::path::PathBuf;

const MAX_LEARNING_LEDGER_JSON_BYTES: usize = 8 * 1024 * 1024;
const MAX_MEMORY_NUDGE_CANDIDATES: usize = 64;

fn parse_session_id(session_id_str: &str) -> PyResult<u128> {
    let session_id = if let Some(hex) = session_id_str.strip_prefix("0x") {
        u128::from_str_radix(hex, 16)
    } else {
        session_id_str.parse::<u128>()
    }
    .map_err(|error| {
        pyo3::exceptions::PyValueError::new_err(format!(
            "Invalid session_id '{}': {}",
            session_id_str, error
        ))
    })?;
    if session_id == 0 {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "session_id must be non-zero",
        ));
    }
    Ok(session_id)
}

fn parse_nudge_id(value: &serde_json::Value, name: &str) -> PyResult<u128> {
    let raw = match value {
        serde_json::Value::String(value) => value.clone(),
        serde_json::Value::Number(value) => value.to_string(),
        _ => {
            return Err(pyo3::exceptions::PyValueError::new_err(format!(
                "{name} must be a decimal or hexadecimal integer"
            )));
        }
    };
    let parsed = if let Some(hex) = raw.strip_prefix("0x") {
        u128::from_str_radix(hex, 16)
    } else {
        raw.parse::<u128>()
    }
    .map_err(|error| {
        pyo3::exceptions::PyValueError::new_err(format!("{name} is invalid: {error}"))
    })?;
    if parsed == 0 {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "{name} must be non-zero"
        )));
    }
    Ok(parsed)
}

fn parse_nudge_candidates(
    candidates_json: &str,
    session_id: u128,
) -> PyResult<Vec<MemoryCandidate>> {
    let decoded: serde_json::Value = serde_json::from_str(candidates_json).map_err(|error| {
        pyo3::exceptions::PyValueError::new_err(format!(
            "memory nudge candidates must be valid JSON: {error}"
        ))
    })?;
    let values = decoded.as_array().ok_or_else(|| {
        pyo3::exceptions::PyValueError::new_err("memory nudge candidates must be a JSON array")
    })?;
    if values.is_empty() || values.len() > MAX_MEMORY_NUDGE_CANDIDATES {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "memory nudge candidates must contain 1..{} items",
            MAX_MEMORY_NUDGE_CANDIDATES
        )));
    }
    values
        .iter()
        .map(|value| {
            let object = value.as_object().ok_or_else(|| {
                pyo3::exceptions::PyValueError::new_err(
                    "each memory nudge candidate must be an object",
                )
            })?;
            if object.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "content" | "relevance_score" | "source_session_id"
                )
            }) {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "memory nudge candidate contains an unsupported field",
                ));
            }
            let content = object
                .get("content")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    pyo3::exceptions::PyValueError::new_err(
                        "memory nudge candidate content must be a string",
                    )
                })?;
            if content.trim().is_empty() || content.len() > MAX_MEMORY_CANDIDATE_BYTES {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "memory nudge candidate content is empty or too large",
                ));
            }
            let score = object
                .get("relevance_score")
                .and_then(serde_json::Value::as_f64)
                .ok_or_else(|| {
                    pyo3::exceptions::PyValueError::new_err(
                        "memory nudge candidate relevance_score must be a number",
                    )
                })?;
            if !score.is_finite() || !(0.0..=1.0).contains(&score) {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "memory nudge candidate relevance_score must be between 0 and 1",
                ));
            }
            let source_session_id = object
                .get("source_session_id")
                .map(|value| parse_nudge_id(value, "source_session_id"))
                .transpose()?
                .unwrap_or(session_id);
            if source_session_id != session_id {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "candidate source_session_id must match session_id",
                ));
            }
            MemoryCandidate::new(content.to_string(), score as f32, source_session_id).ok_or_else(
                || {
                    pyo3::exceptions::PyValueError::new_err(
                        "memory nudge candidate failed native validation",
                    )
                },
            )
        })
        .collect()
}

fn derive_nudge_component_id(
    kind: &[u8],
    nudge_id: u128,
    session_id: u128,
    candidate_hash: [u8; 32],
    ordinal: usize,
    owner_id: &str,
    scope_kind: &str,
) -> u128 {
    let mut hasher = Hasher::new();
    hasher.update(b"aegis-memory-nudge-component-v1");
    hasher.update(&[0]);
    hasher.update(kind);
    hasher.update(&[0]);
    hasher.update(&nudge_id.to_le_bytes());
    hasher.update(&session_id.to_le_bytes());
    hasher.update(&candidate_hash);
    hasher.update(&(ordinal as u64).to_le_bytes());
    hasher.update(owner_id.as_bytes());
    hasher.update(&[0]);
    hasher.update(scope_kind.as_bytes());
    let digest = *hasher.finalize().as_bytes();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    let value = u128::from_le_bytes(bytes);
    if value == 0 { 1 } else { value }
}

fn memory_owner(owner_id: Option<String>) -> PyResult<String> {
    match owner_id {
        None => Ok(session_profile_id()),
        Some(value) if value.trim().is_empty() => Err(pyo3::exceptions::PyValueError::new_err(
            "owner_id must be non-empty when provided",
        )),
        Some(value) => Ok(value),
    }
}

fn memory_scope(scope_kind: Option<String>) -> PyResult<String> {
    match scope_kind {
        None => Ok("USER_PRIVATE".to_string()),
        Some(value) if value.trim().is_empty() => Err(pyo3::exceptions::PyValueError::new_err(
            "scope_kind must be non-empty when provided",
        )),
        Some(value) => Ok(value),
    }
}

fn memory_subject(subject_id: Option<String>, owner_id: &str) -> PyResult<String> {
    match subject_id {
        None => Ok(owner_id.to_string()),
        Some(value) if value.trim().is_empty() => Err(pyo3::exceptions::PyValueError::new_err(
            "subject_id must be non-empty when provided",
        )),
        Some(value) => Ok(value),
    }
}

fn memory_view_json(view: &crate::memory::repository::MemoryRecordView) -> serde_json::Value {
    serde_json::json!({
        "memory_id": format!("0x{:x}", view.memory_id),
        "owner_id": view.owner_id,
        "scope_kind": view.scope_kind,
        "memory_kind": view.memory_kind,
        "lifecycle": view.lifecycle,
        "validation": view.validation,
        "validation_basis": view.validation_basis,
        "validation_reason": view.validation_reason,
        "revision": view.revision,
        "observed_at_ms": view.observed_at_ms,
        "content_hash": view.content_hash.as_ref().map(hex32),
        "content": view.content,
        "source_session_id": view.source_session_id.map(|value| format!("0x{:x}", value)),
        "nudge_id": view.nudge_id.map(|value| format!("0x{:x}", value)),
        "nudge_hash": view.nudge_hash.as_ref().map(hex32),
        "candidate_hash": view.candidate_hash.as_ref().map(hex32),
        "relevance_score": view.relevance_score_micros.map(|value| f64::from(value) / 1_000_000.0),
    })
}

fn memory_file_relation_json(
    view: &crate::memory::repository::MemoryFileRelationView,
) -> serde_json::Value {
    serde_json::json!({
        "relation_id": format!("0x{:x}", view.relation_id),
        "memory_id": format!("0x{:x}", view.memory_id),
        "scope_kind": view.scope_kind,
        "project_id": view.project_id,
        "relative_path": view.relative_path,
        "source_revision": view.source_revision,
        "source_content_hash": hex32(&view.source_content_hash),
        "memory_revision": view.memory_revision,
        "memory_content_hash": hex32(&view.memory_content_hash),
        "created_at_ms": view.created_at_ms,
        "memory_lifecycle": view.memory_lifecycle,
        "memory_validation": view.memory_validation,
        "memory_content_current": view.memory_content_current,
    })
}

fn parse_memory_digest(value: &str, name: &str) -> PyResult<[u8; 32]> {
    if value.len() != 64 || !value.is_ascii() {
        return Err(pyo3::exceptions::PyValueError::new_err(format!(
            "{name} must be a 64-character hexadecimal digest"
        )));
    }
    let mut digest = [0_u8; 32];
    let (pairs, remainder) = value.as_bytes().as_chunks::<2>();
    debug_assert!(remainder.is_empty());
    for (index, pair) in pairs.iter().enumerate() {
        let pair = std::str::from_utf8(pair).map_err(|_| {
            pyo3::exceptions::PyValueError::new_err(format!(
                "{name} must be a 64-character hexadecimal digest"
            ))
        })?;
        digest[index] = u8::from_str_radix(pair, 16).map_err(|_| {
            pyo3::exceptions::PyValueError::new_err(format!(
                "{name} must be a 64-character hexadecimal digest"
            ))
        })?;
    }
    Ok(digest)
}

#[pyfunction]
#[pyo3(signature = (relation_id, memory_id, project_id, relative_path, source_revision, source_content_hash, memory_revision, memory_content_hash, timestamp, scope_kind=None, owner_id=None, subject_id=None))]
pub fn aegis_link_memory_file_relation(
    py: Python<'_>,
    relation_id: u128,
    memory_id: u128,
    project_id: String,
    relative_path: String,
    source_revision: String,
    source_content_hash: String,
    memory_revision: u64,
    memory_content_hash: String,
    timestamp: u64,
    scope_kind: Option<String>,
    owner_id: Option<String>,
    subject_id: Option<String>,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let owner_id = memory_owner(owner_id)?;
            let scope_kind = memory_scope(scope_kind)?;
            let subject_id = memory_subject(subject_id, &owner_id)?;
            let source_content_hash =
                parse_memory_digest(&source_content_hash, "source_content_hash")?;
            let memory_content_hash =
                parse_memory_digest(&memory_content_hash, "memory_content_hash")?;
            let repository = get_memory_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Memory repository init failed: {error}"
                ))
            })?;
            let relation = repository
                .lock()
                .link_file_relation_as(
                    relation_id,
                    memory_id,
                    &subject_id,
                    &owner_id,
                    &scope_kind,
                    &project_id,
                    &relative_path,
                    &source_revision,
                    source_content_hash,
                    memory_revision,
                    memory_content_hash,
                    timestamp,
                )
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Memory file relation link failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-memory-file-relation-v1",
                "relation": memory_file_relation_json(&relation),
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (project_id, relative_path, scope_kind=None, owner_id=None, subject_id=None))]
pub fn aegis_list_memory_file_relations(
    py: Python<'_>,
    project_id: String,
    relative_path: String,
    scope_kind: Option<String>,
    owner_id: Option<String>,
    subject_id: Option<String>,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let owner_id = memory_owner(owner_id)?;
            let scope_kind = memory_scope(scope_kind)?;
            let subject_id = memory_subject(subject_id, &owner_id)?;
            let repository = get_memory_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Memory repository init failed: {error}"
                ))
            })?;
            let relations = repository
                .lock()
                .list_file_relations_as(
                    &subject_id,
                    &owner_id,
                    &scope_kind,
                    &project_id,
                    &relative_path,
                )
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Memory file relation list failed: {error:?}"
                    ))
                })?;
            let relations = relations
                .iter()
                .map(memory_file_relation_json)
                .collect::<Vec<_>>();
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-memory-file-relations-v1",
                "relations": relations,
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (project_id, relative_path, limit, after_created_at_ms=None, after_relation_id=None, scope_kind=None, owner_id=None, subject_id=None))]
pub fn aegis_list_memory_file_relations_page(
    py: Python<'_>,
    project_id: String,
    relative_path: String,
    limit: usize,
    after_created_at_ms: Option<u64>,
    after_relation_id: Option<u128>,
    scope_kind: Option<String>,
    owner_id: Option<String>,
    subject_id: Option<String>,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            if !(1..=MAX_FILE_RELATION_PAGE_SIZE).contains(&limit) {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "file relation page limit must be between 1 and {MAX_FILE_RELATION_PAGE_SIZE}"
                )));
            }
            let cursor = match (after_created_at_ms, after_relation_id) {
                (None, None) => None,
                (Some(created_at_ms), Some(relation_id))
                    if created_at_ms > 0 && relation_id > 0 =>
                {
                    Some(MemoryFileRelationCursor {
                        created_at_ms,
                        relation_id,
                    })
                }
                (Some(_), Some(_)) => {
                    return Err(pyo3::exceptions::PyValueError::new_err(
                        "file relation page cursor values must be positive",
                    ));
                }
                _ => {
                    return Err(pyo3::exceptions::PyValueError::new_err(
                        "file relation page cursor fields must be supplied together",
                    ));
                }
            };
            let owner_id = memory_owner(owner_id)?;
            let scope_kind = memory_scope(scope_kind)?;
            let subject_id = memory_subject(subject_id, &owner_id)?;
            let repository = get_memory_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Memory repository init failed: {error}"
                ))
            })?;
            let page = repository
                .lock()
                .list_file_relations_page_as(
                    &subject_id,
                    &owner_id,
                    &scope_kind,
                    &project_id,
                    &relative_path,
                    limit,
                    cursor,
                )
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Memory file relation page failed: {error:?}"
                    ))
                })?;
            let relations = page
                .relations
                .iter()
                .map(memory_file_relation_json)
                .collect::<Vec<_>>();
            let next_cursor = page.next_cursor.map(|cursor| {
                serde_json::json!({
                    "created_at_ms": cursor.created_at_ms,
                    "relation_id": format!("0x{:x}", cursor.relation_id),
                })
            });
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-memory-file-relation-page-v1",
                "relations": relations,
                "next_cursor": next_cursor,
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (project_id, relative_path, source_content_hash, limit, scope_kind=None, owner_id=None, subject_id=None))]
pub fn aegis_list_current_memory_file_relations(
    py: Python<'_>,
    project_id: String,
    relative_path: String,
    source_content_hash: String,
    limit: usize,
    scope_kind: Option<String>,
    owner_id: Option<String>,
    subject_id: Option<String>,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            if limit > MAX_FILE_RELATION_CONTEXT_RESULTS {
                return Err(pyo3::exceptions::PyValueError::new_err(format!(
                    "file relation context limit exceeds maximum of {MAX_FILE_RELATION_CONTEXT_RESULTS}"
                )));
            }
            let source_content_hash =
                parse_memory_digest(&source_content_hash, "source content hash")?;
            let owner_id = memory_owner(owner_id)?;
            let scope_kind = memory_scope(scope_kind)?;
            let subject_id = memory_subject(subject_id, &owner_id)?;
            let repository = get_memory_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Memory repository init failed: {error}"
                ))
            })?;
            let relations = repository
                .lock()
                .list_current_file_relations_for_context_as(
                    &subject_id,
                    &owner_id,
                    &scope_kind,
                    &project_id,
                    &relative_path,
                    &source_content_hash,
                    limit,
                )
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Current memory file relation list failed: {error:?}"
                    ))
                })?;
            let relations = relations
                .iter()
                .map(memory_file_relation_json)
                .collect::<Vec<_>>();
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-memory-file-relations-v1",
                "relations": relations,
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (relation_id, project_id, relative_path, timestamp, scope_kind=None, owner_id=None, subject_id=None))]
pub fn aegis_unlink_memory_file_relation(
    py: Python<'_>,
    relation_id: u128,
    project_id: String,
    relative_path: String,
    timestamp: u64,
    scope_kind: Option<String>,
    owner_id: Option<String>,
    subject_id: Option<String>,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let owner_id = memory_owner(owner_id)?;
            let scope_kind = memory_scope(scope_kind)?;
            let subject_id = memory_subject(subject_id, &owner_id)?;
            let repository = get_memory_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Memory repository init failed: {error}"
                ))
            })?;
            let removed = repository
                .lock()
                .unlink_file_relation_as(
                    relation_id,
                    &subject_id,
                    &owner_id,
                    &scope_kind,
                    &project_id,
                    &relative_path,
                    timestamp,
                )
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Memory file relation unlink failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-memory-file-relation-unlink-v1",
                "removed": removed,
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (memory_id, content, timestamp, request_id, scope_kind=None, owner_id=None, subject_id=None, memory_kind=None))]
pub fn aegis_capture_memory(
    py: Python<'_>,
    memory_id: u128,
    content: String,
    timestamp: u64,
    request_id: u128,
    scope_kind: Option<String>,
    owner_id: Option<String>,
    subject_id: Option<String>,
    memory_kind: Option<String>,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let owner_id = memory_owner(owner_id)?;
            let scope_kind = memory_scope(scope_kind)?;
            let subject_id = memory_subject(subject_id, &owner_id)?;
            let memory_kind = memory_kind.unwrap_or_else(|| DEFAULT_MEMORY_KIND.to_string());
            let repository = get_memory_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Memory repository init failed: {error}"
                ))
            })?;
            let outcome = match repository.lock().capture_with_kind_as(
                memory_id,
                &subject_id,
                &owner_id,
                &scope_kind,
                &memory_kind,
                &content,
                timestamp,
                request_id,
            ) {
                Ok(outcome) => outcome,
                Err(crate::memory::repository::MemoryRepositoryError::CommittedIndexPending {
                    memory_id: committed_memory_id,
                    ..
                }) => {
                    return serde_json::to_string(&serde_json::json!({
                        "schema": "aegis-memory-capture-v1",
                        "status": "committed_index_pending",
                        "memory_id": format!("0x{:x}", committed_memory_id),
                        "owner_id": owner_id,
                        "scope_kind": scope_kind,
                        "memory_kind": memory_kind,
                        "lifecycle": "CANDIDATE",
                        "validation": "UNREVIEWED",
                        "index_pending": true,
                    }))
                    .map_err(|error| {
                        pyo3::exceptions::PyRuntimeError::new_err(format!(
                            "Serialization failed: {error}"
                        ))
                    });
                }
                Err(error) => {
                    return Err(pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "Memory capture failed: {error:?}"
                    )));
                }
            };
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-memory-capture-v1",
                "status": if outcome.index_pending {
                    "committed_index_pending"
                } else if outcome.created {
                    "committed"
                } else {
                    "replayed"
                },
                "memory_id": format!("0x{:x}", memory_id),
                "owner_id": owner_id,
                "scope_kind": scope_kind,
                "memory_kind": memory_kind,
                "lifecycle": "CANDIDATE",
                "validation": "UNREVIEWED",
                "content_hash": hex32(&outcome.content_hash),
                "index_pending": outcome.index_pending,
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (memory_id, scope_kind=None, owner_id=None, subject_id=None))]
pub fn aegis_inspect_memory(
    py: Python<'_>,
    memory_id: u128,
    scope_kind: Option<String>,
    owner_id: Option<String>,
    subject_id: Option<String>,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let owner_id = memory_owner(owner_id)?;
            let scope_kind = memory_scope(scope_kind)?;
            let subject_id = memory_subject(subject_id, &owner_id)?;
            let repository = get_memory_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Memory repository init failed: {error}"
                ))
            })?;
            let view = repository
                .lock()
                .inspect_as(memory_id, &subject_id, &owner_id, &scope_kind)
                .map_err(|error| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "Memory inspect failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-memory-record-v1",
                "found": view.is_some(),
                "record": view.as_ref().map(memory_view_json),
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (query, top_k=5usize, scope_kind=None, owner_id=None, subject_id=None))]
pub fn aegis_search_memories(
    py: Python<'_>,
    query: String,
    top_k: usize,
    scope_kind: Option<String>,
    owner_id: Option<String>,
    subject_id: Option<String>,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let owner_id = memory_owner(owner_id)?;
            let scope_kind = memory_scope(scope_kind)?;
            let subject_id = memory_subject(subject_id, &owner_id)?;
            let repository = get_memory_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Memory repository init failed: {error}"
                ))
            })?;
            let records = repository
                .lock()
                .search_candidates_as(&query, &subject_id, &owner_id, &scope_kind, top_k)
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Memory search failed: {error:?}"
                    ))
                })?;
            let results = records.iter().map(memory_view_json).collect::<Vec<_>>();
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-memory-search-result-v1",
                "query": query,
                "top_k": top_k,
                "count": results.len(),
                "results": results,
                "gate": "CandidateOnly",
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
pub fn aegis_backup_memory_store(py: Python<'_>, destination: String) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            if destination.trim().is_empty() {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "destination must be non-empty",
                ));
            }
            let repository = get_memory_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Memory repository init failed: {error}"
                ))
            })?;
            repository
                .lock()
                .backup_to(PathBuf::from(&destination))
                .map_err(|error| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "Memory backup failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-memory-backup-v1",
                "status": "committed",
                "destination": destination,
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
pub fn aegis_grant_memory_access(
    py: Python<'_>,
    subject_id: String,
    owner_id: String,
    scope_kind: String,
    can_read: bool,
    can_write: bool,
    expires_at_ms: Option<u64>,
    expected_revision: Option<u64>,
    updated_at_ms: u64,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let repository = get_memory_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Memory repository init failed: {error}"
                ))
            })?;
            let actor_id = session_profile_id();
            let revision = repository
                .lock()
                .grant_access_as(
                    &actor_id,
                    &subject_id,
                    &owner_id,
                    &scope_kind,
                    can_read,
                    can_write,
                    expires_at_ms,
                    expected_revision,
                    updated_at_ms,
                )
                .map_err(|error| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "Memory grant failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-memory-grant-v1",
                "status": "committed",
                "subject_id": subject_id,
                "owner_id": owner_id,
                "scope_kind": scope_kind,
                "can_read": can_read,
                "can_write": can_write,
                "revision": revision,
                "expires_at_ms": expires_at_ms,
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
pub fn aegis_revoke_memory_access(
    py: Python<'_>,
    subject_id: String,
    owner_id: String,
    scope_kind: String,
    expected_revision: u64,
    revoked_at_ms: u64,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let repository = get_memory_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Memory repository init failed: {error}"
                ))
            })?;
            let actor_id = session_profile_id();
            let revision = repository
                .lock()
                .revoke_access_as(
                    &actor_id,
                    &subject_id,
                    &owner_id,
                    &scope_kind,
                    expected_revision,
                    revoked_at_ms,
                )
                .map_err(|error| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "Memory revoke failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-memory-grant-v1",
                "status": "revoked",
                "subject_id": subject_id,
                "owner_id": owner_id,
                "scope_kind": scope_kind,
                "revision": revision,
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (memory_id, request_id, timestamp, scope_kind=None, owner_id=None, subject_id=None, expected_revision=None))]
pub fn aegis_forget_memory(
    py: Python<'_>,
    memory_id: u128,
    request_id: u128,
    timestamp: u64,
    scope_kind: Option<String>,
    owner_id: Option<String>,
    subject_id: Option<String>,
    expected_revision: Option<u64>,
) -> PyResult<String> {
    py.detach(move || {
        memory_transition(
            memory_id,
            request_id,
            timestamp,
            scope_kind,
            owner_id,
            subject_id,
            expected_revision,
            "forget",
        )
    })
}

#[pyfunction]
#[pyo3(signature = (memory_id, content, expected_revision, request_id, timestamp, scope_kind=None, owner_id=None, subject_id=None))]
pub fn aegis_correct_memory(
    py: Python<'_>,
    memory_id: u128,
    content: String,
    expected_revision: u64,
    request_id: u128,
    timestamp: u64,
    scope_kind: Option<String>,
    owner_id: Option<String>,
    subject_id: Option<String>,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let owner_id = memory_owner(owner_id)?;
            let scope_kind = memory_scope(scope_kind)?;
            let subject_id = memory_subject(subject_id, &owner_id)?;
            let repository = get_memory_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Memory repository init failed: {error}"
                ))
            })?;
            let revision = repository
                .lock()
                .correct_as(
                    memory_id,
                    &subject_id,
                    &owner_id,
                    &scope_kind,
                    &content,
                    expected_revision,
                    request_id,
                    timestamp,
                )
                .map_err(|error| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "Memory correction failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-memory-correction-v1",
                "status": "committed",
                "memory_id": format!("0x{:x}", memory_id),
                "owner_id": owner_id,
                "scope_kind": scope_kind,
                "revision": revision,
                "lifecycle": "CANDIDATE",
                "validation": "UNREVIEWED",
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (memory_id, validation, basis=None, reason=None, expected_revision=0u64, request_id=0u128, timestamp=0u64, scope_kind=None, owner_id=None, subject_id=None))]
pub fn aegis_validate_memory(
    py: Python<'_>,
    memory_id: u128,
    validation: String,
    basis: Option<String>,
    reason: Option<String>,
    expected_revision: u64,
    request_id: u128,
    timestamp: u64,
    scope_kind: Option<String>,
    owner_id: Option<String>,
    subject_id: Option<String>,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let owner_id = memory_owner(owner_id)?;
            let scope_kind = memory_scope(scope_kind)?;
            let subject_id = memory_subject(subject_id, &owner_id)?;
            let repository = get_memory_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Memory repository init failed: {error}"
                ))
            })?;
            let revision = repository
                .lock()
                .validate_as(
                    memory_id,
                    &subject_id,
                    &owner_id,
                    &scope_kind,
                    &validation,
                    basis.as_deref(),
                    reason.as_deref(),
                    expected_revision,
                    request_id,
                    timestamp,
                )
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Memory validation failed: {error:?}"
                    ))
                })?;
            let lifecycle = if validation == "ACCEPTED" {
                "ACTIVE"
            } else {
                "CANDIDATE"
            };
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-memory-validation-v1",
                "status": "committed",
                "memory_id": format!("0x{:x}", memory_id),
                "owner_id": owner_id,
                "scope_kind": scope_kind,
                "lifecycle": lifecycle,
                "validation": validation,
                "validation_basis": basis,
                "validation_reason": reason,
                "revision": revision,
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (memory_id, request_id, timestamp, scope_kind=None, owner_id=None, subject_id=None, expected_revision=None))]
pub fn aegis_restore_memory(
    py: Python<'_>,
    memory_id: u128,
    request_id: u128,
    timestamp: u64,
    scope_kind: Option<String>,
    owner_id: Option<String>,
    subject_id: Option<String>,
    expected_revision: Option<u64>,
) -> PyResult<String> {
    py.detach(move || {
        memory_transition(
            memory_id,
            request_id,
            timestamp,
            scope_kind,
            owner_id,
            subject_id,
            expected_revision,
            "restore",
        )
    })
}

#[pyfunction]
#[pyo3(signature = (memory_id, request_id, timestamp, scope_kind=None, owner_id=None, subject_id=None, expected_revision=None))]
pub fn aegis_purge_memory(
    py: Python<'_>,
    memory_id: u128,
    request_id: u128,
    timestamp: u64,
    scope_kind: Option<String>,
    owner_id: Option<String>,
    subject_id: Option<String>,
    expected_revision: Option<u64>,
) -> PyResult<String> {
    py.detach(move || {
        memory_transition(
            memory_id,
            request_id,
            timestamp,
            scope_kind,
            owner_id,
            subject_id,
            expected_revision,
            "purge",
        )
    })
}

fn memory_transition(
    memory_id: u128,
    request_id: u128,
    timestamp: u64,
    scope_kind: Option<String>,
    owner_id: Option<String>,
    subject_id: Option<String>,
    expected_revision: Option<u64>,
    operation: &str,
) -> PyResult<String> {
    py_safe(move || {
        let owner_id = memory_owner(owner_id)?;
        let scope_kind = memory_scope(scope_kind)?;
        let subject_id = memory_subject(subject_id, &owner_id)?;
        if !matches!(operation, "forget" | "restore" | "purge") {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "unsupported memory transition operation",
            ));
        }
        let repository = get_memory_repository().map_err(|error| {
            pyo3::exceptions::PyRuntimeError::new_err(format!(
                "Memory repository init failed: {error}"
            ))
        })?;
        let changed = match operation {
            "forget" => repository.lock().forget_as_checked(
                memory_id,
                &subject_id,
                &owner_id,
                &scope_kind,
                request_id,
                timestamp,
                expected_revision,
            ),
            "restore" => repository.lock().restore_as_checked(
                memory_id,
                &subject_id,
                &owner_id,
                &scope_kind,
                request_id,
                timestamp,
                expected_revision,
            ),
            "purge" => repository.lock().purge_as_checked(
                memory_id,
                &subject_id,
                &owner_id,
                &scope_kind,
                request_id,
                timestamp,
                expected_revision,
            ),
            _ => {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "unsupported memory transition operation",
                ));
            }
        }
        .map_err(|error| {
            pyo3::exceptions::PyRuntimeError::new_err(format!(
                "Memory {operation} failed: {error:?}"
            ))
        })?;
        serde_json::to_string(&serde_json::json!({
            "schema": "aegis-memory-transition-v1",
            "status": if changed { "committed" } else { "replayed_or_noop" },
            "operation": operation,
            "memory_id": format!("0x{:x}", memory_id),
            "owner_id": owner_id,
            "scope_kind": scope_kind,
        }))
        .map_err(|error| {
            pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
        })
    })?
}

// Learning Loop PyO3 Bindings (Sprint 5 — Python DX Bridge)
// ─────────────────────────────────────────────────────────────────────────

/// Return a JSON object with learning loop statistics:
///   { "ledger_events": N, "improved_skills": M, "nudged_memories": K,
///     "indexed_sessions": S, "user_models": U }
/// These stats are computed live from the Rust LearningLedger and
/// in-memory indices — no filesystem round-trip.
#[pyfunction]
fn get_learning_stats_inner(
    ledger_json: String,
    _skill_registry_stats_json: String,
    search_index_count: u64,
    user_model_count: u64,
) -> PyResult<String> {
    py_safe(move || {
        if ledger_json.len() > MAX_LEARNING_LEDGER_JSON_BYTES {
            return Err(pyo3::exceptions::PyValueError::new_err(
                "ledger_json exceeds the bounded learning input size",
            ));
        }
        // Parse the ledger to count events by type
        let ledger: serde_json::Value = serde_json::from_str(&ledger_json).map_err(|e| {
            pyo3::exceptions::PyValueError::new_err(format!("Invalid ledger JSON: {}", e))
        })?;

        let total_events = ledger
            .get("events")
            .and_then(|v| v.as_array())
            .map(|arr| arr.len())
            .unwrap_or(0);

        // Count SkillImproved events for improved_skills
        let improved_skills = ledger
            .get("events")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter(|ev| ev.get("type").and_then(|t| t.as_str()) == Some("SkillImproved"))
                    .count()
            })
            .unwrap_or(0);

        // Count only confirmed durable commits. Historical MemoryPersisted
        // events are legacy and are intentionally not treated as proof of a
        // commit.
        let nudged_memories = ledger
            .get("events")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter(|ev| ev.get("type").and_then(|t| t.as_str()) == Some("MemoryCommitted"))
                    .count()
            })
            .unwrap_or(0);

        let index = get_session_index().map_err(|error| {
            pyo3::exceptions::PyRuntimeError::new_err(format!(
                "Session index init failed: {error:?}"
            ))
        })?;
        let indexed_session_count = u64::try_from(index.lock().len_scoped(&session_profile_id()))
            .map_err(|_| {
            pyo3::exceptions::PyOverflowError::new_err("session index count exceeds u64")
        })?;
        let final_search_index_count = search_index_count.max(indexed_session_count);

        let stats = serde_json::json!({
            "schema": "aegis-learning-stats-v1",
            "ledger_events": total_events,
            "improved_skills": improved_skills,
            "nudged_memories": nudged_memories,
            "indexed_sessions": final_search_index_count,
            "user_models": user_model_count,
        });

        serde_json::to_string(&stats).map_err(|e| {
            pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {}", e))
        })
    })?
}

#[pyfunction]
#[pyo3(signature = (ledger_json, _skill_registry_stats_json=String::new(), search_index_count=0u64, user_model_count=0u64))]
pub fn aegis_get_learning_stats(
    py: Python<'_>,
    ledger_json: String,
    _skill_registry_stats_json: String,
    search_index_count: u64,
    user_model_count: u64,
) -> PyResult<String> {
    py.detach(move || {
        get_learning_stats_inner(
            ledger_json,
            _skill_registry_stats_json,
            search_index_count,
            user_model_count,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::get_learning_stats_inner as aegis_get_learning_stats;

    #[test]
    fn learning_stats_rejects_oversized_ledger_before_json_parse() {
        let oversized = "x".repeat(super::MAX_LEARNING_LEDGER_JSON_BYTES + 1);
        let result = aegis_get_learning_stats(oversized, String::new(), 0, 0);
        assert!(result.is_err());
    }

    #[cfg(feature = "python-extension")]
    #[test]
    fn memory_transition_rejects_unknown_operation_without_panicking() {
        pyo3::Python::initialize();
        let result = super::memory_transition(
            1,
            1,
            1,
            None,
            Some("owner".to_string()),
            None,
            None,
            "unknown",
        );
        let error = result.expect_err("unknown operations must fail closed");
        assert!(
            error
                .to_string()
                .contains("unsupported memory transition operation")
        );
    }
}

/// Filter and persist bounded memory candidates for the given session.
///
/// The operation is deliberately candidate-only: it never promotes a record
/// to ACTIVE and never hydrates a candidate into model context. The old
/// no-candidate call remains a compatibility acknowledgment.
#[pyfunction]
#[pyo3(signature = (session_id_str, nudge_id=0u128, candidate_count=0usize, candidates_json=None, relevance_threshold=0.7f32, scope_kind=None, owner_id=None))]
pub fn aegis_trigger_memory_nudge(
    py: Python<'_>,
    session_id_str: String,
    nudge_id: u128,
    candidate_count: usize,
    candidates_json: Option<String>,
    relevance_threshold: f32,
    scope_kind: Option<String>,
    owner_id: Option<String>,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let session_id = parse_session_id(&session_id_str)?;
            let Some(candidates_json) = candidates_json else {
                let ack = serde_json::json!({
                    "schema": "aegis-memory-nudge-status-v2",
                    "status": "not_executed",
                    "candidate_only": true,
                    "durable_commit": false,
                    "session_id": format!("0x{:x}", session_id),
                    "nudge_id": nudge_id,
                    "candidate_count": candidate_count,
                    "message": "Candidate nudge validated by the compatibility bridge; no background queue or durable commit was executed.",
                });
                return serde_json::to_string(&ack).map_err(|error| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "Serialization failed: {error}"
                    ))
                });
            };
            if nudge_id == 0 {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "nudge_id must be non-zero when candidates are supplied",
                ));
            }
            if !relevance_threshold.is_finite() || !(0.0..=1.0).contains(&relevance_threshold) {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "relevance_threshold must be between 0 and 1",
                ));
            }
            let raw_candidates = parse_nudge_candidates(&candidates_json, session_id)?;
            if candidate_count != 0 && candidate_count != raw_candidates.len() {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "candidate_count does not match the candidate payload",
                ));
            }
            let owner_id = memory_owner(owner_id)?;
            let scope_kind = memory_scope(scope_kind)?;
            let ledger = get_session_ledger().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Learning ledger init failed: {error}"
                ))
            })?;
            let nudge = MemoryNudgeSystem::new(relevance_threshold).periodic_nudge(
                nudge_id,
                session_id,
                raw_candidates,
                &mut ledger.lock(),
                None,
            );
            let nudge = match nudge {
                Ok(nudge) => nudge,
                Err(crate::memory::nudge::MemoryError::EmptyCandidates) => {
                    let ack = serde_json::json!({
                        "schema": "aegis-memory-nudge-status-v3",
                        "status": "no_candidates",
                        "candidate_only": true,
                        "durable_commit": false,
                        "durable_candidate_commit": false,
                        "session_id": format!("0x{:x}", session_id),
                        "nudge_id": nudge_id,
                        "candidate_count": 0,
                        "message": "No candidate met the relevance threshold.",
                    });
                    return serde_json::to_string(&ack).map_err(|error| {
                        pyo3::exceptions::PyRuntimeError::new_err(format!(
                            "Serialization failed: {error}"
                        ))
                    });
                }
                Err(error) => {
                    return Err(pyo3::exceptions::PyValueError::new_err(format!(
                        "Memory nudge validation failed: {error:?}"
                    )));
                }
            };
            let repository = get_memory_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Memory repository init failed: {error}"
                ))
            })?;
            let mut repository = repository.lock();
            let mut staged = 0usize;
            let mut replayed = 0usize;
            let mut index_pending = 0usize;
            let mut errors = Vec::new();
            for (ordinal, candidate) in nudge.candidates.iter().enumerate() {
                let memory_id = derive_nudge_component_id(
                    b"memory",
                    nudge_id,
                    session_id,
                    candidate.content_hash,
                    ordinal,
                    &owner_id,
                    &scope_kind,
                );
                let request_id = derive_nudge_component_id(
                    b"request",
                    nudge_id,
                    session_id,
                    candidate.content_hash,
                    ordinal,
                    &owner_id,
                    &scope_kind,
                );
                let provenance = MemoryNudgeProvenance {
                    source_session_id: candidate.source_session_id,
                    nudge_id,
                    nudge_hash: nudge.nudge_hash,
                    candidate_hash: candidate.content_hash,
                    relevance_score_micros: (f64::from(candidate.relevance_score) * 1_000_000.0)
                        .round() as u32,
                };
                match repository.capture_nudged_candidate(
                    memory_id,
                    &owner_id,
                    &owner_id,
                    &scope_kind,
                    DEFAULT_MEMORY_KIND,
                    &candidate.content,
                    nudge.timestamp,
                    request_id,
                    &provenance,
                ) {
                    Ok(outcome) if outcome.created => staged += 1,
                    Ok(_) => replayed += 1,
                    Err(crate::memory::repository::MemoryRepositoryError::CommittedIndexPending {
                        ..
                    }) => {
                        staged += 1;
                        index_pending += 1;
                    }
                    Err(error) => errors.push(format!("candidate {ordinal}: {error:?}")),
                }
            }
            let persisted = staged + replayed;
            let status = if errors.is_empty() {
                "committed"
            } else if persisted > 0 {
                "partial"
            } else {
                "failed"
            };
            let ack = serde_json::json!({
                "schema": "aegis-memory-nudge-status-v3",
                "status": status,
                "candidate_only": true,
                "durable_commit": false,
                "durable_candidate_commit": persisted > 0,
                "activation": "requires_explicit_validation",
                "session_id": format!("0x{:x}", session_id),
                "nudge_id": nudge_id,
                "nudge_hash": hex32(&nudge.nudge_hash),
                "candidate_count": nudge.candidates.len(),
                "staged_count": staged,
                "replayed_count": replayed,
                "index_pending_count": index_pending,
                "errors": errors,
            });
            serde_json::to_string(&ack).map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

/// Index a session transcript for cross-session recall and return its content hash.
#[pyfunction]
pub fn aegis_index_session(
    py: Python<'_>,
    session_id: u128,
    content: String,
    timestamp: u64,
) -> PyResult<String> {
    aegis_index_session_scoped(
        py,
        session_id,
        content,
        timestamp,
        "USER_PRIVATE".to_string(),
        session_profile_id(),
    )
}

/// Index a session with an explicit scope and owner. The owner is validated
/// again by the Rust storage owner; it is not a UI-provided permission grant.
#[pyfunction]
pub fn aegis_index_session_scoped(
    py: Python<'_>,
    session_id: u128,
    content: String,
    timestamp: u64,
    scope_kind: String,
    owner_id: String,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let index = get_session_index().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Session index init failed: {error:?}"
                ))
            })?;
            let mut index = index.lock();
            let session_ledger = get_session_ledger().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Session ledger init failed: {error:?}"
                ))
            })?;
            let mut ledger = session_ledger.lock();
            let content_hash = index
                .index_session_durable_scoped(
                    session_id,
                    &content,
                    timestamp,
                    &scope_kind,
                    &owner_id,
                    &mut ledger,
                    None,
                )
                .map_err(|err| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!("Index failed: {:?}", err))
                })?;
            Ok(hex32(&content_hash))
        })?
    })
}

/// Read the authoritative transcript for a session. Search results alone
/// never hydrate model context; callers must request this separately.
#[pyfunction]
#[pyo3(signature = (session_id, owner_id=None))]
pub fn aegis_read_session_content(
    py: Python<'_>,
    session_id: u128,
    owner_id: Option<String>,
) -> PyResult<Option<String>> {
    aegis_read_session_content_scoped(py, session_id, "USER_PRIVATE".to_string(), owner_id)
}

#[pyfunction]
#[pyo3(signature = (session_id, scope_kind="USER_PRIVATE".to_string(), owner_id=None))]
pub fn aegis_read_session_content_scoped(
    py: Python<'_>,
    session_id: u128,
    scope_kind: String,
    owner_id: Option<String>,
) -> PyResult<Option<String>> {
    py.detach(move || {
        py_safe(move || {
            let owner_id = owner_id.unwrap_or_else(session_profile_id);
            let index = get_session_index().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Session index init failed: {error:?}"
                ))
            })?;
            index
                .lock()
                .read_session_content_scoped(session_id, &scope_kind, &owner_id)
                .map_err(|error| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "Session hydration failed: {error:?}"
                    ))
                })
        })?
    })
}

/// Read one authorized session source together with its immutable revision
/// metadata. This is the hydration boundary; candidate search stays payload-free.
#[pyfunction]
#[pyo3(signature = (session_id, scope_kind="USER_PRIVATE".to_string(), owner_id=None))]
pub fn aegis_read_session_record_scoped(
    py: Python<'_>,
    session_id: u128,
    scope_kind: String,
    owner_id: Option<String>,
) -> PyResult<Option<String>> {
    py.detach(move || {
        py_safe(move || {
            let owner_id = memory_owner(owner_id)?;
            let scope_kind = memory_scope(Some(scope_kind))?;
            let index = get_session_index().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Session index init failed: {error:?}"
                ))
            })?;
            let record = index
                .lock()
                .read_session_record_scoped(session_id, &scope_kind, &owner_id)
                .map_err(|error| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "Session source read failed: {error:?}"
                    ))
                })?;
            record
                .map(|source| {
                    serde_json::to_string(&serde_json::json!({
                        "session_id": format!("0x{:x}", source.document.session_id),
                        "content_hash": hex32(&source.document.content_hash),
                        "timestamp": source.document.timestamp,
                        "scope_kind": source.document.scope_kind,
                        "owner_id": source.document.owner_id,
                        "content": source.content,
                    }))
                    .map_err(|error| {
                        pyo3::exceptions::PyRuntimeError::new_err(format!(
                            "Serialization failed: {error}"
                        ))
                    })
                })
                .transpose()
        })?
    })
}

/// Search past sessions and return cryptographically-bound candidate refs.
///
/// Returns a JSON object with an array of CandidateEvidenceRef-like results:
///   {
///     "schema": "aegis-session-search-result-v1",
///     "query": "...",
///     "top_k": 5,
///     "count": ..., "results": [...],
///     "tier": "ColdVectorExpansion",
///     "gate": "CandidateOnly"
///   }
///
/// **Security**: results are CandidateOnlyGate-tiered — they are NOT truth
/// and cannot be used as PhysicalWitness or PolicyApproval.
#[pyfunction]
#[pyo3(signature = (query, top_k=5usize))]
pub fn aegis_search_past_sessions(py: Python<'_>, query: String, top_k: usize) -> PyResult<String> {
    aegis_search_past_sessions_scoped(
        py,
        query,
        top_k,
        "USER_PRIVATE".to_string(),
        Some(session_profile_id()),
    )
}

/// Search sessions within one owner scope. Results remain candidate-only
/// references and never include source text.
#[pyfunction]
#[pyo3(signature = (query, top_k=5usize, scope_kind="USER_PRIVATE".to_string(), owner_id=None))]
pub fn aegis_search_past_sessions_scoped(
    py: Python<'_>,
    query: String,
    top_k: usize,
    scope_kind: String,
    owner_id: Option<String>,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            if query.len() > 64 * 1024 {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "query exceeds the bounded session search size",
                ));
            }
            if query.trim().is_empty() {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "query must be non-empty",
                ));
            }

            if top_k == 0 || top_k > 100 {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "top_k must be between 1 and 100",
                ));
            }

            let session_index = get_session_index().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Session index init failed: {error:?}"
                ))
            })?;
            let index = session_index.lock();
            let owner_id = memory_owner(owner_id)?;
            let scope_kind = memory_scope(Some(scope_kind))?;
            let candidates = index.search_sessions_scoped(&query, top_k, &scope_kind, &owner_id);

            let tier_name = |tier: crate::evidence_index::EvidenceCandidateTier| -> &'static str {
                match tier {
                    crate::evidence_index::EvidenceCandidateTier::ActivatedContext => "ActivatedContext",
                    crate::evidence_index::EvidenceCandidateTier::LexicalBaseline => "LexicalBaseline",
                    crate::evidence_index::EvidenceCandidateTier::LexicalBm25 => "LexicalBm25",
                    crate::evidence_index::EvidenceCandidateTier::FstExpansion => "FstExpansion",
                    crate::evidence_index::EvidenceCandidateTier::BitmapFilter => "BitmapFilter",
                    crate::evidence_index::EvidenceCandidateTier::ExactSimdRerank => "ExactSimdRerank",
                    crate::evidence_index::EvidenceCandidateTier::ColdVectorExpansion => "ColdVectorExpansion",
                    crate::evidence_index::EvidenceCandidateTier::AgenticProgramOutput => "AgenticProgramOutput",
                    crate::evidence_index::EvidenceCandidateTier::BrowserPageSearch => "BrowserPageSearch",
                    crate::evidence_index::EvidenceCandidateTier::AstSignatureMatch => "AstSignatureMatch",
                }
            };

            let envelope_tier = candidates
                .first()
                .map(|c| tier_name(c.origin_tier))
                .unwrap_or("LexicalBm25");

            let results: Vec<serde_json::Value> = candidates
                .iter()
                .map(|c| {
                    serde_json::json!({
                        "evidence_ref_hash": hex32(&c.evidence_ref_hash),
                        "segment_id": c.segment_id,
                        "tier": tier_name(c.origin_tier),
                        "score": (c.score_quantized as f64) / (crate::evidence_index::CANDIDATE_SCORE_PPM_MAX as f64),
                        "epoch_hash": hex32(&c.index_epoch_hash),
                    })
                })
                .collect();

            let envelope = serde_json::json!({
                "schema": "aegis-session-search-result-v1",
                "query": query,
                "top_k": top_k,
                "count": results.len(),
                "results": results,
                "tier": envelope_tier,
                "gate": "CandidateOnly",
            });

            serde_json::to_string(&envelope).map_err(|e| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {}", e))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (memory_id, supporting, scope_kind="USER_PRIVATE".to_string(), owner_id=None, subject_id=None, observed_at_ms=None, code_fingerprint_hex=None))]
pub fn aegis_record_memory_reflection(
    py: Python<'_>,
    memory_id: &Bound<'_, PyAny>,
    supporting: bool,
    scope_kind: String,
    owner_id: Option<String>,
    subject_id: Option<String>,
    observed_at_ms: Option<u64>,
    code_fingerprint_hex: Option<String>,
) -> PyResult<String> {
    let memory_id: u128 = if let Ok(raw_int) = memory_id.extract::<u128>() {
        raw_int
    } else if let Ok(raw_str) = memory_id.extract::<String>() {
        let trimmed = raw_str.trim();
        let parsed = if let Some(hex_body) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
        {
            u128::from_str_radix(hex_body, 16)
        } else {
            trimmed.parse::<u128>()
        };
        parsed.map_err(|_| {
            pyo3::exceptions::PyValueError::new_err(
                "memory_id must be a positive integer or 0x hex identifier",
            )
        })?
    } else {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "memory_id must be an int or string",
        ));
    };
    if memory_id == 0 {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "memory_id must be non-zero",
        ));
    }
    py.detach(move || {
        py_safe(move || {
            let owner_id = memory_owner(owner_id)?;
            let subject_id = memory_subject(subject_id, &owner_id)?;
            let scope_kind = memory_scope(Some(scope_kind))?;
            let now_ms = observed_at_ms.unwrap_or_else(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(1)
            });
            let repository =
                get_memory_repository().map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
            let view = repository
                .lock()
                .record_reflection_as(
                    memory_id,
                    &subject_id,
                    &owner_id,
                    &scope_kind,
                    supporting,
                    now_ms,
                    code_fingerprint_hex.as_deref(),
                )
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Memory reflection update failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-memory-reflection-v1",
                "memory_id": format!("0x{:x}", view.memory_id),
                "owner_id": view.owner_id,
                "scope_kind": view.scope_kind,
                "supporting_count": view.supporting_count,
                "contradicting_count": view.contradicting_count,
                "last_reflected_at_ms": view.last_reflected_at_ms,
                "code_fingerprint_hex": view.code_fingerprint_hex,
                "verdict": view.verdict,
            }))
            .map_err(|error| pyo3::exceptions::PyRuntimeError::new_err(error.to_string()))
        })?
    })
}

const MAX_HYPERGRAPH_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_CACHED_HYPERGRAPH_SESSIONS: usize = 32;
const MAX_HYPERGRAPH_SESSION_NODES: usize = 250_000;
const MAX_HYPERGRAPH_SESSION_EDGES: usize = 1_000_000;
const HYPERGRAPH_NATIVE_CAPABILITIES: &[&str] = &["reflect_records", "session_v2"];

#[derive(Default)]
struct CachedHypergraphSession {
    graph: crate::memory::hypergraph::MemoryHypergraph,
    graph_revision: Option<String>,
    finalized: bool,
    last_used_seq: u64,
}

#[derive(Default)]
struct HypergraphSessionRegistry {
    seq: u64,
    sessions: std::collections::BTreeMap<String, CachedHypergraphSession>,
}

impl HypergraphSessionRegistry {
    fn touch_or_insert(&mut self, session_id: &str) -> &mut CachedHypergraphSession {
        self.seq = self.seq.saturating_add(1);
        let seq = self.seq;
        if !self.sessions.contains_key(session_id)
            && self.sessions.len() >= MAX_CACHED_HYPERGRAPH_SESSIONS
        {
            if let Some(evict_id) = self
                .sessions
                .iter()
                .min_by_key(|(_, entry)| entry.last_used_seq)
                .map(|(key, _)| key.clone())
            {
                self.sessions.remove(&evict_id);
            }
        }
        let entry = self.sessions.entry(session_id.to_owned()).or_default();
        entry.last_used_seq = seq;
        entry
    }
}

static HYPERGRAPH_SESSIONS: std::sync::OnceLock<std::sync::Mutex<HypergraphSessionRegistry>> =
    std::sync::OnceLock::new();

fn hypergraph_sessions() -> &'static std::sync::Mutex<HypergraphSessionRegistry> {
    HYPERGRAPH_SESSIONS.get_or_init(|| std::sync::Mutex::new(HypergraphSessionRegistry::default()))
}

fn parse_hypergraph_u128_key(raw: &str) -> Result<u128, String> {
    let trimmed = raw.trim();
    let parsed = if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u128::from_str_radix(hex, 16)
    } else {
        trimmed.parse::<u128>()
    }
    .map_err(|error| format!("invalid hypergraph node key '{trimmed}': {error}"))?;
    if parsed == 0 {
        return Err("hypergraph node key must be non-zero".to_owned());
    }
    Ok(parsed)
}

#[derive(serde::Deserialize)]
struct NodeReflectInput {
    #[serde(default, alias = "supporting_count")]
    supporting_outcomes: u32,
    #[serde(default, alias = "contradicting_count")]
    contradicting_outcomes: u32,
    #[serde(default = "default_last_reflected_ms")]
    last_reflected_at_ms: u64,
    #[serde(default)]
    recorded_code_fingerprint: Option<u64>,
}

fn default_last_reflected_ms() -> u64 {
    1
}

#[derive(serde::Deserialize)]
struct HypergraphAnalyzeInput {
    #[serde(default)]
    op: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    graph_revision: Option<String>,
    #[serde(default)]
    nodes: Vec<crate::memory::hypergraph::HyperNode>,
    #[serde(default)]
    hyperedges: Vec<crate::memory::hypergraph::HyperEdge>,
    #[serde(default)]
    reflect_records: std::collections::BTreeMap<String, NodeReflectInput>,
    #[serde(default)]
    deduplicate: bool,
    #[serde(default)]
    dedup_guards: Option<crate::memory::hypergraph::DedupGuardConfig>,
    #[serde(default)]
    cluster_leiden: bool,
    #[serde(default)]
    max_community_size: Option<usize>,
    #[serde(default)]
    previous_communities: Option<std::collections::BTreeMap<u128, u32>>,
    #[serde(default)]
    changed_paths: Vec<String>,
    #[serde(default)]
    blast_max_hops: Option<u8>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    top_k: Option<usize>,
    #[serde(default)]
    at_timestamp_ms: Option<u64>,
    #[serde(default)]
    retrieval_ablation: Option<crate::memory::hypergraph::RetrievalAblationConfig>,
}

fn apply_hypergraph_batch(
    hg: &mut crate::memory::hypergraph::MemoryHypergraph,
    nodes: Vec<crate::memory::hypergraph::HyperNode>,
    hyperedges: Vec<crate::memory::hypergraph::HyperEdge>,
    reflect_records: std::collections::BTreeMap<String, NodeReflectInput>,
) -> Result<(), (bool, String)> {
    if hg.node_count().saturating_add(nodes.len()) > MAX_HYPERGRAPH_SESSION_NODES {
        return Err((
            true,
            format!("hypergraph exceeds max bounded nodes ({MAX_HYPERGRAPH_SESSION_NODES})"),
        ));
    }
    if hg.hyperedge_count().saturating_add(hyperedges.len()) > MAX_HYPERGRAPH_SESSION_EDGES {
        return Err((
            true,
            format!("hypergraph exceeds max bounded edges ({MAX_HYPERGRAPH_SESSION_EDGES})"),
        ));
    }
    for node in nodes {
        hg.upsert_node(node).map_err(|e| (true, e.to_owned()))?;
    }
    for edge in hyperedges {
        hg.upsert_hyperedge(edge)
            .map_err(|e| (true, e.to_owned()))?;
    }
    for (raw_key, rec) in reflect_records {
        let nid = parse_hypergraph_u128_key(&raw_key).map_err(|e| (true, e))?;
        hg.set_reflect_record(
            nid,
            crate::memory::hypergraph::NodeReflectRecord {
                supporting_outcomes: rec.supporting_outcomes,
                contradicting_outcomes: rec.contradicting_outcomes,
                last_reflected_at_ms: rec.last_reflected_at_ms.max(1),
                recorded_code_fingerprint: rec.recorded_code_fingerprint,
            },
        )
        .map_err(|e| (true, e.to_owned()))?;
    }
    Ok(())
}

fn run_hypergraph_analysis_on(
    hg: &mut crate::memory::hypergraph::MemoryHypergraph,
    input: &HypergraphAnalyzeInput,
    session_id: Option<&str>,
) -> Result<String, (bool, String)> {
    let dedup_report = if input.deduplicate {
        Some(hg.deduplicate_entities(input.dedup_guards.unwrap_or_default()))
    } else {
        None
    };
    let communities = if input.cluster_leiden {
        hg.detect_communities_leiden(
            input
                .max_community_size
                .unwrap_or(crate::memory::hypergraph::DEFAULT_MAX_COMMUNITY_SIZE),
            input.previous_communities.as_ref(),
        )
    } else {
        Vec::new()
    };
    let k = input.top_k.unwrap_or(10).clamp(1, 200);
    let god_nodes = hg.god_nodes(k);
    let surprising_connections = hg.surprising_connections(k);
    let affected_nodes = if input.changed_paths.is_empty() {
        Vec::new()
    } else {
        hg.affected_nodes(
            &input.changed_paths,
            input.blast_max_hops.unwrap_or(3),
            input.at_timestamp_ms,
        )
    };
    let retrieval_hits = if let Some(ref q) = input.query {
        hg.hybrid_retrieve(
            q,
            k,
            input.at_timestamp_ms,
            input.retrieval_ablation.unwrap_or_default(),
        )
    } else {
        Vec::new()
    };
    let mut payload = serde_json::json!({
        "schema": "aegis-hypergraph-analysis-v1",
        "node_count": hg.node_count(),
        "hyperedge_count": hg.hyperedge_count(),
        "reflect_count": hg.reflect_records().len(),
        "dedup_report": dedup_report,
        "communities": communities,
        "god_nodes": god_nodes,
        "surprising_connections": surprising_connections,
        "affected_nodes": affected_nodes,
        "retrieval_hits": retrieval_hits,
        "native_capabilities": HYPERGRAPH_NATIVE_CAPABILITIES,
    });
    if let (Some(sid), Some(obj)) = (session_id, payload.as_object_mut()) {
        obj.insert(
            "session_id".to_owned(),
            serde_json::Value::String(sid.to_owned()),
        );
    }
    serde_json::to_string(&payload).map_err(|error| (false, error.to_string()))
}

fn require_session_id(raw: &Option<String>) -> Result<String, (bool, String)> {
    let trimmed = raw
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 256)
        .ok_or_else(|| {
            (
                true,
                "session_id must be a non-empty bounded string".to_owned(),
            )
        })?;
    Ok(trimmed.to_owned())
}

/// Inner JSON dispatcher supporting both single-shot `"analyze"` and chunked `"session_*"` operations.
pub fn hypergraph_analyze_json_inner(payload_json: &str) -> Result<String, (bool, String)> {
    if payload_json.len() > MAX_HYPERGRAPH_FRAME_BYTES {
        return Err((true, "hypergraph payload exceeds 16 MiB bound".to_owned()));
    }
    let mut input: HypergraphAnalyzeInput = serde_json::from_str(payload_json)
        .map_err(|error| (true, format!("invalid hypergraph JSON: {error}")))?;
    let op = input
        .op
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("analyze")
        .to_owned();

    match op.as_str() {
        "analyze" => {
            let mut hg = crate::memory::hypergraph::MemoryHypergraph::new();
            let nodes = std::mem::take(&mut input.nodes);
            let hyperedges = std::mem::take(&mut input.hyperedges);
            let reflects = std::mem::take(&mut input.reflect_records);
            apply_hypergraph_batch(&mut hg, nodes, hyperedges, reflects)?;
            run_hypergraph_analysis_on(&mut hg, &input, None)
        }
        "session_begin" => {
            let session_id = require_session_id(&input.session_id)?;
            let nodes = std::mem::take(&mut input.nodes);
            let hyperedges = std::mem::take(&mut input.hyperedges);
            let reflects = std::mem::take(&mut input.reflect_records);
            let mut reg = hypergraph_sessions().lock().map_err(|_| {
                (
                    false,
                    "hypergraph session registry lock poisoned".to_owned(),
                )
            })?;
            reg.sessions.remove(&session_id);
            let session = reg.touch_or_insert(&session_id);
            session.graph = crate::memory::hypergraph::MemoryHypergraph::new();
            session.graph_revision = input.graph_revision.clone();
            session.finalized = false;
            if let Err(err) =
                apply_hypergraph_batch(&mut session.graph, nodes, hyperedges, reflects)
            {
                reg.sessions.remove(&session_id);
                return Err(err);
            }
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-hypergraph-session-v2",
                "op": "session_begin",
                "session_id": session_id,
                "graph_revision": session.graph_revision,
                "node_count": session.graph.node_count(),
                "hyperedge_count": session.graph.hyperedge_count(),
                "reflect_count": session.graph.reflect_records().len(),
                "native_capabilities": HYPERGRAPH_NATIVE_CAPABILITIES,
            }))
            .map_err(|error| (false, error.to_string()))
        }
        "session_append" => {
            let session_id = require_session_id(&input.session_id)?;
            let nodes = std::mem::take(&mut input.nodes);
            let hyperedges = std::mem::take(&mut input.hyperedges);
            let reflects = std::mem::take(&mut input.reflect_records);
            let mut reg = hypergraph_sessions().lock().map_err(|_| {
                (
                    false,
                    "hypergraph session registry lock poisoned".to_owned(),
                )
            })?;
            let Some(session) = reg.sessions.get_mut(&session_id) else {
                return Err((true, format!("unknown hypergraph session '{session_id}'")));
            };
            session.finalized = false;
            apply_hypergraph_batch(&mut session.graph, nodes, hyperedges, reflects)?;
            let node_count = session.graph.node_count();
            let edge_count = session.graph.hyperedge_count();
            let reflect_count = session.graph.reflect_records().len();
            reg.seq = reg.seq.saturating_add(1);
            let new_seq = reg.seq;
            if let Some(entry) = reg.sessions.get_mut(&session_id) {
                entry.last_used_seq = new_seq;
            }
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-hypergraph-session-v2",
                "op": "session_append",
                "session_id": session_id,
                "node_count": node_count,
                "hyperedge_count": edge_count,
                "reflect_count": reflect_count,
                "native_capabilities": HYPERGRAPH_NATIVE_CAPABILITIES,
            }))
            .map_err(|error| (false, error.to_string()))
        }
        "session_finalize" => {
            let session_id = require_session_id(&input.session_id)?;
            let mut reg = hypergraph_sessions().lock().map_err(|_| {
                (
                    false,
                    "hypergraph session registry lock poisoned".to_owned(),
                )
            })?;
            reg.seq = reg.seq.saturating_add(1);
            let seq = reg.seq;
            let Some(session) = reg.sessions.get_mut(&session_id) else {
                return Err((true, format!("unknown hypergraph session '{session_id}'")));
            };
            session.last_used_seq = seq;
            if input.graph_revision.is_some() {
                session.graph_revision = input.graph_revision.clone();
            }
            session.finalized = true;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-hypergraph-session-v2",
                "op": "session_finalize",
                "session_id": session_id,
                "graph_revision": session.graph_revision,
                "finalized": true,
                "node_count": session.graph.node_count(),
                "hyperedge_count": session.graph.hyperedge_count(),
                "reflect_count": session.graph.reflect_records().len(),
                "native_capabilities": HYPERGRAPH_NATIVE_CAPABILITIES,
            }))
            .map_err(|error| (false, error.to_string()))
        }
        "session_analyze" => {
            let session_id = require_session_id(&input.session_id)?;
            let ephemeral_reflects = std::mem::take(&mut input.reflect_records);
            let mut working_graph = {
                let mut reg = hypergraph_sessions().lock().map_err(|_| {
                    (
                        false,
                        "hypergraph session registry lock poisoned".to_owned(),
                    )
                })?;
                reg.seq = reg.seq.saturating_add(1);
                let seq = reg.seq;
                let Some(session) = reg.sessions.get_mut(&session_id) else {
                    return Err((true, format!("unknown hypergraph session '{session_id}'")));
                };
                session.last_used_seq = seq;
                session.graph.clone()
            };
            if !ephemeral_reflects.is_empty() {
                apply_hypergraph_batch(
                    &mut working_graph,
                    Vec::new(),
                    Vec::new(),
                    ephemeral_reflects,
                )?;
            }
            run_hypergraph_analysis_on(&mut working_graph, &input, Some(&session_id))
        }
        "session_drop" => {
            let session_id = require_session_id(&input.session_id)?;
            let mut reg = hypergraph_sessions().lock().map_err(|_| {
                (
                    false,
                    "hypergraph session registry lock poisoned".to_owned(),
                )
            })?;
            let existed = reg.sessions.remove(&session_id).is_some();
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-hypergraph-session-v2",
                "op": "session_drop",
                "session_id": session_id,
                "dropped": existed,
                "native_capabilities": HYPERGRAPH_NATIVE_CAPABILITIES,
            }))
            .map_err(|error| (false, error.to_string()))
        }
        other => Err((true, format!("unsupported hypergraph op '{other}'"))),
    }
}

#[pyfunction]
#[pyo3(signature = (payload_json))]
pub fn aegis_hypergraph_analyze_json(py: Python<'_>, payload_json: String) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            hypergraph_analyze_json_inner(&payload_json).map_err(|(is_value, msg)| {
                if is_value {
                    pyo3::exceptions::PyValueError::new_err(msg)
                } else {
                    pyo3::exceptions::PyRuntimeError::new_err(msg)
                }
            })
        })?
    })
}

fn graph_core_query_json_inner(
    workspace_root: &str,
    query: &str,
    top_k: usize,
) -> Result<(bool, String), (bool, String)> {
    let trimmed_root = workspace_root.trim();
    if trimmed_root.is_empty() || trimmed_root.contains('\0') {
        return Err((
            true,
            "workspace_root must be a valid non-empty path".to_owned(),
        ));
    }
    if query.trim().is_empty() || query.len() > 4_096 {
        return Err((true, "query must be bounded non-empty text".to_owned()));
    }
    let bounded_k = top_k.clamp(1, 256);
    let root_path = std::path::Path::new(trimmed_root);
    let engine = aegis_graph_core::GraphEngine::build(root_path, false)
        .map_err(|err| (false, format!("graph-core build failed: {err}")))?;
    let status = engine.status();
    let snap = engine.snapshot();
    let hits = engine.retrieve(query, bounded_k);
    let hit_json: Vec<serde_json::Value> = hits
        .into_iter()
        .map(|h| {
            let sym = snap.sym(h.sym_id);
            let file_path = sym
                .as_ref()
                .and_then(|s| snap.file(s.file_id))
                .map(|f| f.rel_path)
                .unwrap_or_default();
            serde_json::json!({
                "sym_id": h.sym_id,
                "qualname": sym.as_ref().map(|s| s.qualname.as_str()).unwrap_or(""),
                "file_path": file_path,
                "start_line": sym.as_ref().map(|s| s.start_line).unwrap_or(0),
                "end_line": sym.as_ref().map(|s| s.end_line).unwrap_or(0),
                "fused_score": h.fused_score,
                "exact_score": h.exact_score,
                "bm25_score": h.bm25_score,
                "trigram_score": h.trigram_score,
                "ppr_score": h.ppr_score,
            })
        })
        .collect();
    let out = serde_json::json!({
        "schema": "aegis-graph-core-query-v1",
        "status": {
            "epoch": status.epoch,
            "merkle_root": status.merkle_root,
            "file_count": status.file_count,
            "symbol_count": status.symbol_count,
            "edge_count": status.edge_count,
        },
        "hits": hit_json,
    });
    serde_json::to_string(&out)
        .map(|s| (true, s))
        .map_err(|err| {
            (
                false,
                format!("graph-core JSON serialization failed: {err}"),
            )
        })
}

#[pyfunction]
pub fn aegis_graph_core_query_json(
    py: Python<'_>,
    workspace_root: String,
    query: String,
    top_k: usize,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(
            move || match graph_core_query_json_inner(&workspace_root, &query, top_k) {
                Ok((_, payload)) => Ok(payload),
                Err((true, msg)) => Err(pyo3::exceptions::PyValueError::new_err(msg)),
                Err((false, msg)) => Err(pyo3::exceptions::PyRuntimeError::new_err(msg)),
            },
        )?
    })
}

#[cfg(test)]
mod hypergraph_ffi_tests {
    use super::hypergraph_analyze_json_inner;
    use crate::memory::frame::EdgeProvenance;
    use crate::memory::hypergraph::{HyperEdge, HyperNode, HyperNodeKind};

    #[test]
    fn graph_core_query_json_indexes_workspace_and_ranks_symbols() {
        let tmp = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            tmp.path().join("sample.py"),
            "def validate_auth_token(token: str) -> bool:\n    return len(token) > 8\n",
        )
        .expect("write sample.py");
        let (_, json_str) = super::graph_core_query_json_inner(
            tmp.path().to_str().expect("utf8 path"),
            "validate_auth_token",
            5,
        )
        .expect("graph-core query");
        let parsed: serde_json::Value = serde_json::from_str(&json_str).expect("parse json");
        assert_eq!(parsed["schema"], "aegis-graph-core-query-v1");
        assert!(parsed["status"]["file_count"].as_u64().unwrap_or(0) >= 1);
        assert!(parsed["status"]["symbol_count"].as_u64().unwrap_or(0) >= 1);
        assert_eq!(parsed["hits"][0]["qualname"], "validate_auth_token");
    }

    #[test]
    fn single_shot_reflect_records_applies_deprecated_and_corroborated_natively() {
        let mut n1 = HyperNode::new(101, "legacy_token_validator", HyperNodeKind::Symbol);
        n1.summary = "validates legacy bearer tokens".to_owned();
        let mut n2 = HyperNode::new(102, "modern_token_validator", HyperNodeKind::Symbol);
        n2.summary = "validates modern bearer tokens".to_owned();
        let payload = serde_json::json!({
            "nodes": [n1, n2],
            "hyperedges": [],
            "reflect_records": {
                "101": {
                    "supporting_outcomes": 0,
                    "contradicting_outcomes": 5,
                    "last_reflected_at_ms": 1_700_000_000_000u64,
                    "recorded_code_fingerprint": null
                },
                "102": {
                    "supporting_outcomes": 4,
                    "contradicting_outcomes": 0,
                    "last_reflected_at_ms": 1_700_000_000_000u64,
                    "recorded_code_fingerprint": null
                }
            },
            "query": "bearer token validator",
            "top_k": 5,
            "at_timestamp_ms": 1_700_000_001_000u64
        })
        .to_string();

        let out: serde_json::Value =
            serde_json::from_str(&hypergraph_analyze_json_inner(&payload).unwrap()).unwrap();
        assert_eq!(out["reflect_count"], 2);
        let hits = out["retrieval_hits"].as_array().unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0]["node_id"], 102);
        assert_eq!(hits[0]["reflect_disposition"], "CORROBORATED");
        assert_eq!(hits[1]["node_id"], 101);
        assert_eq!(hits[1]["reflect_disposition"], "DEPRECATED");
        assert!(
            hits[0]["fused_score"].as_f64().unwrap() > hits[1]["fused_score"].as_f64().unwrap()
        );
    }

    #[test]
    fn chunked_session_handles_50k_nodes_under_16mib_per_frame() {
        let sid = "bench-50k-test";
        let begin_json = serde_json::json!({
            "op": "session_begin",
            "session_id": sid,
            "graph_revision": "rev-50k",
        })
        .to_string();
        let begin_res: serde_json::Value =
            serde_json::from_str(&hypergraph_analyze_json_inner(&begin_json).unwrap()).unwrap();
        assert_eq!(begin_res["op"], "session_begin");

        let total_nodes = 50_000usize;
        let chunk_size = 5_000usize;
        for start in (0..total_nodes).step_by(chunk_size) {
            let end = (start + chunk_size).min(total_nodes);
            let mut nodes = Vec::with_capacity(end - start);
            let mut edges = Vec::with_capacity(end - start);
            for idx in start..end {
                let nid = (idx + 1) as u128;
                let mut node = HyperNode::new(
                    nid,
                    format!("component_{idx:05}_handler"),
                    HyperNodeKind::Symbol,
                );
                node.source_file = Some(format!("src/pkg_{}/mod_{idx:05}.rs", idx % 20));
                if idx == 42 {
                    node.label = "quantum_consensus_authority_handler".to_owned();
                }
                nodes.push(node);
                if idx > start {
                    edges.push(HyperEdge::binary(
                        1_000_000 + nid,
                        nid - 1,
                        nid,
                        "calls",
                        EdgeProvenance::Extracted,
                        1.0,
                        1.0,
                        1,
                    ));
                }
            }
            let append_json = serde_json::json!({
                "op": "session_append",
                "session_id": sid,
                "nodes": nodes,
                "hyperedges": edges,
            })
            .to_string();
            assert!(
                append_json.len() < 16 * 1024 * 1024,
                "chunk exceeded 16 MiB: {}",
                append_json.len()
            );
            let _ = hypergraph_analyze_json_inner(&append_json).unwrap();
        }

        let fin_json = serde_json::json!({
            "op": "session_finalize",
            "session_id": sid,
            "graph_revision": "rev-50k",
        })
        .to_string();
        let fin_res: serde_json::Value =
            serde_json::from_str(&hypergraph_analyze_json_inner(&fin_json).unwrap()).unwrap();
        assert_eq!(fin_res["node_count"], total_nodes);
        assert_eq!(fin_res["finalized"], true);

        let query_json = serde_json::json!({
            "op": "session_analyze",
            "session_id": sid,
            "deduplicate": false,
            "cluster_leiden": false,
            "query": "quantum consensus authority",
            "top_k": 5,
        })
        .to_string();
        let query_res: serde_json::Value =
            serde_json::from_str(&hypergraph_analyze_json_inner(&query_json).unwrap()).unwrap();
        assert_eq!(query_res["node_count"], total_nodes);
        let hits = query_res["retrieval_hits"].as_array().unwrap();
        assert!(!hits.is_empty());
        assert_eq!(hits[0]["node_id"], 43);

        let drop_json = serde_json::json!({
            "op": "session_drop",
            "session_id": sid,
        })
        .to_string();
        let drop_res: serde_json::Value =
            serde_json::from_str(&hypergraph_analyze_json_inner(&drop_json).unwrap()).unwrap();
        assert_eq!(drop_res["dropped"], true);
    }
}
