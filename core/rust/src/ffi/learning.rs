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

fn bind_memory_subject(
    subject_id: Option<&str>,
    session: &str,
) -> Result<String, (bool, &'static str)> {
    match subject_id {
        None => Ok(session.to_string()),
        Some(value) if value.trim().is_empty() => {
            Err((false, "subject_id must be non-empty when provided"))
        }
        Some(value) if value != session => Err((
            true,
            "subject_id must match the authenticated session profile",
        )),
        Some(_) => Ok(session.to_string()),
    }
}

fn memory_subject(subject_id: Option<String>, _owner_id: &str) -> PyResult<String> {
    let session = session_profile_id();
    bind_memory_subject(subject_id.as_deref(), &session).map_err(|(is_perm, msg)| {
        if is_perm {
            pyo3::exceptions::PyPermissionError::new_err(msg)
        } else {
            pyo3::exceptions::PyValueError::new_err(msg)
        }
    })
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
    reflections:
        Option<std::collections::BTreeMap<u128, crate::memory::hypergraph::NodeReflectRecord>>,
    #[serde(default)]
    dead_ends: Option<Vec<(String, u128, u64)>>,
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
    if let Some(ref refl) = input.reflections {
        for (&nid, rec) in refl {
            let _ = hg.set_reflect_record(nid, rec.clone());
        }
    }
    if let Some(ref des) = input.dead_ends {
        for (q, nid, ts) in des {
            let _ = hg.record_dead_end(q, *nid, *ts);
        }
    }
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

const MAX_CACHED_GRAPH_CORE_ENGINES: usize = 8;

type GraphCoreEngineLru = (
    std::collections::VecDeque<std::path::PathBuf>,
    std::collections::HashMap<std::path::PathBuf, std::sync::Arc<aegis_graph_core::GraphEngine>>,
);

static GRAPH_CORE_ENGINES: std::sync::OnceLock<parking_lot::Mutex<GraphCoreEngineLru>> =
    std::sync::OnceLock::new();

fn get_or_open_graph_core_engine(
    root_path: &std::path::Path,
) -> Result<std::sync::Arc<aegis_graph_core::GraphEngine>, (bool, String)> {
    let canon = std::fs::canonicalize(root_path).unwrap_or_else(|_| root_path.to_path_buf());
    let cache = GRAPH_CORE_ENGINES.get_or_init(|| {
        parking_lot::Mutex::new((
            std::collections::VecDeque::new(),
            std::collections::HashMap::new(),
        ))
    });
    if canon.join(".aegis").is_dir() {
        let engine = aegis_graph_core::GraphEngine::open_or_build(&canon)
            .map_err(|err| (false, format!("graph-core open_or_build failed: {err}")))?;
        let mut guard = cache.lock();
        if !guard.1.contains_key(&canon) {
            if guard.0.len() >= MAX_CACHED_GRAPH_CORE_ENGINES
                && let Some(evicted) = guard.0.pop_front()
            {
                guard.1.remove(&evicted);
            }
            guard.0.push_back(canon.clone());
        }
        guard.1.insert(canon, std::sync::Arc::clone(&engine));
        return Ok(engine);
    }
    {
        let guard = cache.lock();
        if let Some(existing) = guard.1.get(&canon) {
            return Ok(std::sync::Arc::clone(existing));
        }
    }
    let built = aegis_graph_core::GraphEngine::build(&canon, false)
        .map_err(|err| (false, format!("graph-core build failed: {err}")))?;
    let mut guard = cache.lock();
    if let Some(existing) = guard.1.get(&canon) {
        return Ok(std::sync::Arc::clone(existing));
    }
    if guard.0.len() >= MAX_CACHED_GRAPH_CORE_ENGINES
        && let Some(evicted) = guard.0.pop_front()
    {
        guard.1.remove(&evicted);
    }
    guard.0.push_back(canon.clone());
    guard.1.insert(canon, std::sync::Arc::clone(&built));
    Ok(built)
}

fn validate_graph_core_workspace(workspace_root: &str) -> Result<&std::path::Path, (bool, String)> {
    let trimmed_root = workspace_root.trim();
    if trimmed_root.is_empty() || trimmed_root.contains('\0') {
        return Err((
            true,
            "workspace_root must be a valid non-empty path".to_owned(),
        ));
    }
    Ok(std::path::Path::new(trimmed_root))
}

fn graph_core_query_json_inner(
    workspace_root: &str,
    query: &str,
    top_k: usize,
) -> Result<(bool, String), (bool, String)> {
    let root_path = validate_graph_core_workspace(workspace_root)?;
    if query.trim().is_empty() || query.len() > 4_096 {
        return Err((true, "query must be bounded non-empty text".to_owned()));
    }
    let bounded_k = top_k.clamp(1, 256);
    let engine = get_or_open_graph_core_engine(root_path)?;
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

fn graph_core_section_json_inner(
    workspace_root: &str,
    target: &str,
    max_chars: usize,
) -> Result<(bool, String), (bool, String)> {
    let root_path = validate_graph_core_workspace(workspace_root)?;
    let trimmed_target = target.trim();
    if trimmed_target.is_empty() || trimmed_target.len() > 2_048 {
        return Err((
            true,
            "target must be bounded non-empty section query".to_owned(),
        ));
    }
    let bounded_chars = max_chars.clamp(128, aegis_graph_core::protocol::MAX_SECTION_CHARS);
    let engine = get_or_open_graph_core_engine(root_path)?;
    let slice = engine
        .query_section(trimmed_target, bounded_chars)
        .map_err(|err| (false, format!("graph-core section lookup failed: {err}")))?;
    let out = match slice {
        Some(sec) => serde_json::json!({
            "schema": "aegis-graph-core-section-v1",
            "found": true,
            "section": sec,
        }),
        None => serde_json::json!({
            "schema": "aegis-graph-core-section-v1",
            "found": false,
            "section": serde_json::Value::Null,
        }),
    };
    serde_json::to_string(&out)
        .map(|s| (true, s))
        .map_err(|err| {
            (
                false,
                format!("graph-core section JSON serialization failed: {err}"),
            )
        })
}

#[pyfunction]
#[pyo3(signature = (workspace_root, target, max_chars=8_000))]
pub fn aegis_graph_core_section_json(
    py: Python<'_>,
    workspace_root: String,
    target: String,
    max_chars: usize,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(
            move || match graph_core_section_json_inner(&workspace_root, &target, max_chars) {
                Ok((_, payload)) => Ok(payload),
                Err((true, msg)) => Err(pyo3::exceptions::PyValueError::new_err(msg)),
                Err((false, msg)) => Err(pyo3::exceptions::PyRuntimeError::new_err(msg)),
            },
        )?
    })
}

fn graph_core_blast_radius_json_inner(
    workspace_root: &str,
    changed_paths: &[String],
    max_hops: u8,
    include_seams: bool,
    include_tests: bool,
    token_budget: usize,
) -> Result<(bool, String), (bool, String)> {
    let root_path = validate_graph_core_workspace(workspace_root)?;
    if changed_paths.is_empty() || changed_paths.len() > 256 {
        return Err((
            true,
            "changed_paths must contain 1..=256 relative paths".to_owned(),
        ));
    }
    let bounded_hops = max_hops.clamp(1, 6);
    let bounded_budget = token_budget.clamp(64, 16_384);
    let engine = get_or_open_graph_core_engine(root_path)?;
    let (res, rendered) = engine.blast_radius_with_budget(
        changed_paths,
        bounded_hops,
        include_seams,
        include_tests,
        bounded_budget,
    );
    let impacted: Vec<serde_json::Value> = res
        .impacted_syms
        .iter()
        .take(128)
        .map(|s| {
            serde_json::json!({
                "sym_id": s.sym_id,
                "hop": s.hop,
                "impact_score": s.impact_score,
                "via_rel": format!("{:?}", s.via_rel),
            })
        })
        .collect();
    let touched_seams: Vec<serde_json::Value> = res
        .touched_seams
        .iter()
        .take(64)
        .map(|ts| {
            serde_json::json!({
                "src_sym_id": ts.src_sym_id,
                "dst_sym_id": ts.dst_sym_id,
                "rel_kind": format!("{:?}", ts.rel_kind),
            })
        })
        .collect();
    let out = serde_json::json!({
        "schema": "aegis-graph-core-blast-v1",
        "changed_files": res.changed_files,
        "impacted_count": res.impacted_syms.len(),
        "impacted_syms": impacted,
        "touched_seams": touched_seams,
        "affected_test_syms": res.affected_test_syms,
        "affected_test_commands": res.affected_test_commands,
        "rendered": rendered,
        "estimated_tokens": aegis_graph_core::protocol::estimate_tokens(&rendered),
    });
    serde_json::to_string(&out)
        .map(|s| (true, s))
        .map_err(|err| {
            (
                false,
                format!("graph-core blast JSON serialization failed: {err}"),
            )
        })
}

#[pyfunction]
#[pyo3(signature = (workspace_root, changed_paths, max_hops=2, include_seams=true, include_tests=true, token_budget=384))]
pub fn aegis_graph_core_blast_radius_json(
    py: Python<'_>,
    workspace_root: String,
    changed_paths: Vec<String>,
    max_hops: u8,
    include_seams: bool,
    include_tests: bool,
    token_budget: usize,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            match graph_core_blast_radius_json_inner(
                &workspace_root,
                &changed_paths,
                max_hops,
                include_seams,
                include_tests,
                token_budget,
            ) {
                Ok((_, payload)) => Ok(payload),
                Err((true, msg)) => Err(pyo3::exceptions::PyValueError::new_err(msg)),
                Err((false, msg)) => Err(pyo3::exceptions::PyRuntimeError::new_err(msg)),
            }
        })?
    })
}

const MAX_STATEFUL_HYPERGRAPH_HANDLES: usize = 32;
const MAX_HYPERGRAPH_DELTA_JSON_BYTES: usize = 8 * 1024 * 1024;
const MAX_HYPERGRAPH_DELTA_NODES: usize = 5_000;
const MAX_HYPERGRAPH_DELTA_EDGES: usize = 20_000;
const MAX_HYPERGRAPH_DELTA_REMOVALS: usize = 10_000;

static STATEFUL_HYPERGRAPHS: std::sync::OnceLock<
    parking_lot::Mutex<
        std::collections::HashMap<
            u64,
            std::sync::Arc<parking_lot::Mutex<crate::memory::hypergraph::StatefulHypergraphEngine>>,
        >,
    >,
> = std::sync::OnceLock::new();
static NEXT_HYPERGRAPH_HANDLE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn stateful_hypergraph_registry() -> &'static parking_lot::Mutex<
    std::collections::HashMap<
        u64,
        std::sync::Arc<parking_lot::Mutex<crate::memory::hypergraph::StatefulHypergraphEngine>>,
    >,
> {
    STATEFUL_HYPERGRAPHS.get_or_init(|| parking_lot::Mutex::new(std::collections::HashMap::new()))
}

fn check_stateful_handle_capacity(current_len: usize) -> Result<(), &'static str> {
    if current_len >= MAX_STATEFUL_HYPERGRAPH_HANDLES {
        return Err("stateful hypergraph handle limit exceeded; close unused handles first");
    }
    Ok(())
}

fn validate_hypergraph_delta_limits(
    delta_json_bytes: usize,
    nodes_len: usize,
    edges_len: usize,
    remove_nodes_len: usize,
    remove_edges_len: usize,
) -> Result<(), &'static str> {
    if delta_json_bytes > MAX_HYPERGRAPH_DELTA_JSON_BYTES {
        return Err("delta_json exceeds maximum byte limit");
    }
    if nodes_len > MAX_HYPERGRAPH_DELTA_NODES {
        return Err("delta exceeds maximum node count");
    }
    if edges_len > MAX_HYPERGRAPH_DELTA_EDGES {
        return Err("delta exceeds maximum hyperedge count");
    }
    if remove_nodes_len > MAX_HYPERGRAPH_DELTA_REMOVALS
        || remove_edges_len > MAX_HYPERGRAPH_DELTA_REMOVALS
    {
        return Err("delta exceeds maximum removal count");
    }
    Ok(())
}

fn lookup_hypergraph_handle(
    handle_id: u64,
) -> PyResult<std::sync::Arc<parking_lot::Mutex<crate::memory::hypergraph::StatefulHypergraphEngine>>>
{
    stateful_hypergraph_registry()
        .lock()
        .get(&handle_id)
        .cloned()
        .ok_or_else(|| {
            pyo3::exceptions::PyKeyError::new_err(format!("unknown hypergraph handle {handle_id}"))
        })
}

#[pyfunction]
#[pyo3(signature = (db_path=None, csr_path=None))]
pub fn aegis_hypergraph_open(
    py: Python<'_>,
    db_path: Option<String>,
    csr_path: Option<String>,
) -> PyResult<u64> {
    py.detach(move || {
        py_safe(move || {
            let map = stateful_hypergraph_registry();
            check_stateful_handle_capacity(map.lock().len())
                .map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
            let csr = csr_path.map(std::path::PathBuf::from);
            let mut engine = crate::memory::hypergraph::StatefulHypergraphEngine::new(csr);
            if let Some(ref db) = db_path {
                let (graph, manifest) = {
                    let repo = engine
                        .ensure_db_repo(std::path::Path::new(db))
                        .map_err(|e| {
                            pyo3::exceptions::PyRuntimeError::new_err(format!(
                                "open db failed: {e:?}"
                            ))
                        })?;
                    repo.load_hypergraph_state().map_err(|e| {
                        pyo3::exceptions::PyRuntimeError::new_err(format!(
                            "load graph failed: {e:?}"
                        ))
                    })?
                };
                engine.graph = graph;
                engine.file_manifest = manifest;
                if let Some(path) = engine.csr_path.clone()
                    && engine.graph.node_count() > 0
                {
                    let expected_digest = engine.manifest_digest();
                    let manifest_stale = !engine.file_manifest.is_empty()
                        && engine.csr_lsm.sidecar_manifest_digest() != Some(expected_digest);
                    if engine.csr_lsm.live_node_count() != engine.graph.node_count()
                        || manifest_stale
                    {
                        engine.compact_csr_to(&path).map_err(|e| {
                            pyo3::exceptions::PyRuntimeError::new_err(format!(
                                "compact csr failed: {e}"
                            ))
                        })?;
                    }
                }
            }
            let mut guard = map.lock();
            check_stateful_handle_capacity(guard.len())
                .map_err(pyo3::exceptions::PyRuntimeError::new_err)?;
            let handle_id =
                NEXT_HYPERGRAPH_HANDLE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            guard.insert(
                handle_id,
                std::sync::Arc::new(parking_lot::Mutex::new(engine)),
            );
            Ok(handle_id)
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (handle_id, delta_json, db_path=None))]
pub fn aegis_hypergraph_upsert_delta(
    py: Python<'_>,
    handle_id: u64,
    delta_json: String,
    db_path: Option<String>,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            validate_hypergraph_delta_limits(delta_json.len(), 0, 0, 0, 0)
                .map_err(pyo3::exceptions::PyValueError::new_err)?;
            #[derive(serde::Deserialize)]
            struct DeltaInput {
                #[serde(default)]
                nodes: Vec<crate::memory::hypergraph::HyperNode>,
                #[serde(default)]
                hyperedges: Vec<crate::memory::hypergraph::HyperEdge>,
                #[serde(default)]
                remove_node_ids: Vec<u128>,
                #[serde(default)]
                remove_edge_ids: Vec<u128>,
                #[serde(default = "default_true")]
                deduplicate: bool,
                #[serde(default = "default_true")]
                recluster: bool,
            }
            fn default_true() -> bool {
                true
            }
            let input: DeltaInput = serde_json::from_str(&delta_json).map_err(|e| {
                pyo3::exceptions::PyValueError::new_err(format!("invalid delta JSON: {e}"))
            })?;
            validate_hypergraph_delta_limits(
                delta_json.len(),
                input.nodes.len(),
                input.hyperedges.len(),
                input.remove_node_ids.len(),
                input.remove_edge_ids.len(),
            )
            .map_err(pyo3::exceptions::PyValueError::new_err)?;
            let arc = lookup_hypergraph_handle(handle_id)?;
            let mut engine = arc.lock();
            let (n_up, e_up) = engine
                .upsert_delta_with_removals(
                    input.nodes,
                    input.hyperedges,
                    &input.remove_node_ids,
                    &input.remove_edge_ids,
                    input.deduplicate,
                    input.recluster,
                )
                .map_err(pyo3::exceptions::PyValueError::new_err)?;
            if let Some(ref db) = db_path {
                let db_p = std::path::PathBuf::from(db);
                let mut repo_opt = engine.db_repo.take();
                let needs_open = repo_opt
                    .as_ref()
                    .is_none_or(|(cached_path, _)| cached_path != &db_p);
                if needs_open {
                    let repo =
                        crate::memory::repository::MemoryRepository::open(&db_p).map_err(|e| {
                            pyo3::exceptions::PyRuntimeError::new_err(format!(
                                "open db failed: {e:?}"
                            ))
                        })?;
                    repo_opt = Some((db_p, repo));
                }
                let save_res = repo_opt
                    .as_mut()
                    .expect("db_repo initialized")
                    .1
                    .save_hypergraph_state(&engine.graph, &engine.file_manifest);
                engine.db_repo = repo_opt;
                save_res.map_err(|e| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!("save failed: {e:?}"))
                })?;
            }
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-hypergraph-delta-v2",
                "upserted_nodes": n_up,
                "upserted_edges": e_up,
                "node_count": engine.graph.node_count(),
                "hyperedge_count": engine.graph.hyperedge_count(),
                "revision": engine.revision,
            }))
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (handle_id, workspace_root, exclude_patterns=None, db_path=None, changed_paths=None))]
pub fn aegis_hypergraph_sync_workspace(
    py: Python<'_>,
    handle_id: u64,
    workspace_root: String,
    exclude_patterns: Option<Vec<String>>,
    db_path: Option<String>,
    changed_paths: Option<Vec<String>>,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let arc = lookup_hypergraph_handle(handle_id)?;
            let mut engine = arc.lock();
            let excludes = exclude_patterns.unwrap_or_default();
            let (report, changed_files, removed_files, full_compacted) = engine
                .sync_workspace_detailed(
                    std::path::Path::new(&workspace_root),
                    &excludes,
                    changed_paths.as_deref(),
                    None,
                )
                .map_err(pyo3::exceptions::PyValueError::new_err)?;
            if let Some(ref db) = db_path
                && (report.files_reindexed > 0 || report.files_removed > 0)
            {
                let db_p = std::path::PathBuf::from(db);
                let mut repo_opt = engine.db_repo.take();
                let needs_open = repo_opt
                    .as_ref()
                    .is_none_or(|(cached_path, _)| cached_path != &db_p);
                if needs_open {
                    let repo =
                        crate::memory::repository::MemoryRepository::open(&db_p).map_err(|e| {
                            pyo3::exceptions::PyRuntimeError::new_err(format!(
                                "open db failed: {e:?}"
                            ))
                        })?;
                    repo_opt = Some((db_p, repo));
                }
                let save_res = if !full_compacted && changed_files.len() + removed_files.len() <= 16
                {
                    repo_opt
                        .as_mut()
                        .expect("db_repo initialized")
                        .1
                        .save_hypergraph_incremental(
                            &changed_files,
                            &removed_files,
                            &engine.graph,
                            &engine.file_manifest,
                        )
                } else {
                    repo_opt
                        .as_mut()
                        .expect("db_repo initialized")
                        .1
                        .save_hypergraph_state(&engine.graph, &engine.file_manifest)
                };
                engine.db_repo = repo_opt;
                save_res.map_err(|e| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "hypergraph save failed: {e:?}"
                    ))
                })?;
            }
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-hypergraph-sync-v2",
                "report": report,
                "node_count": engine.graph.node_count(),
                "hyperedge_count": engine.graph.hyperedge_count(),
                "revision": engine.revision,
            }))
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (handle_id, node_id, supporting, observed_at_ms=None, code_fingerprint=None, dead_end_query=None, db_path=None))]
pub fn aegis_hypergraph_record_reflect(
    py: Python<'_>,
    handle_id: u64,
    node_id: u128,
    supporting: bool,
    observed_at_ms: Option<u64>,
    code_fingerprint: Option<u64>,
    dead_end_query: Option<String>,
    db_path: Option<String>,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let arc = lookup_hypergraph_handle(handle_id)?;
            let mut engine = arc.lock();
            let ts = observed_at_ms.unwrap_or_else(crate::memory::hypergraph::utc_now_ms);
            if let Some(ref q) = dead_end_query {
                engine
                    .graph
                    .record_dead_end(q, node_id, ts)
                    .map_err(pyo3::exceptions::PyValueError::new_err)?;
            }
            let verdict = engine
                .graph
                .record_reflect_outcome(node_id, supporting, ts, code_fingerprint)
                .map_err(pyo3::exceptions::PyValueError::new_err)?;
            if let Some(ref db) = db_path {
                let db_p = std::path::PathBuf::from(db);
                let mut repo_opt = engine.db_repo.take();
                let needs_open = repo_opt
                    .as_ref()
                    .is_none_or(|(cached_path, _)| cached_path != &db_p);
                if needs_open {
                    let repo =
                        crate::memory::repository::MemoryRepository::open(&db_p).map_err(|e| {
                            pyo3::exceptions::PyRuntimeError::new_err(format!(
                                "open db failed: {e:?}"
                            ))
                        })?;
                    repo_opt = Some((db_p, repo));
                }
                let save_res = repo_opt
                    .as_mut()
                    .expect("db_repo initialized")
                    .1
                    .save_hypergraph_reflections(&engine.graph);
                engine.db_repo = repo_opt;
                save_res.map_err(|e| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "save reflections failed: {e:?}"
                    ))
                })?;
            }
            #[derive(serde::Serialize)]
            struct ReflectResponse {
                schema: &'static str,
                node_id: u128,
                observed_at_ms: u64,
                verdict: crate::memory::fidelity::ExperientialReflectVerdict,
            }
            serde_json::to_string(&ReflectResponse {
                schema: "aegis-hypergraph-reflect-v2",
                node_id,
                observed_at_ms: ts,
                verdict,
            })
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
        })?
    })
}

#[derive(serde::Serialize)]
struct Agw2ClipJson {
    dropped_nodes: usize,
    dropped_edges: usize,
    dropped_hyperedges: usize,
}

fn parse_agw2_mode_arg(raw: &str) -> PyResult<crate::memory::wire_agw2::Agw2Mode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "c" | "compact" => Ok(crate::memory::wire_agw2::Agw2Mode::Compact),
        "f" | "full" => Ok(crate::memory::wire_agw2::Agw2Mode::Full),
        _ => crate::memory::wire_agw2::Agw2Mode::from_code(raw)
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string())),
    }
}

/// Encode an owned `Agw2Graph` AFTER releasing any hypergraph mutex so invoking a
/// Python `token_counter` (e.g. `tiktoken`) can never trigger a GIL <-> mutex deadlock.
fn encode_agw2_with_optional_py_counter(
    py: Python<'_>,
    graph: &crate::memory::wire_agw2::Agw2Graph,
    mode: crate::memory::wire_agw2::Agw2Mode,
    max_tokens: Option<usize>,
    token_counter: Option<Py<PyAny>>,
) -> PyResult<(String, crate::memory::wire_agw2::Agw2ClipStats)> {
    if let Some(counter_obj) = token_counter {
        let cb = counter_obj.bind(py);
        if !cb.is_callable() {
            return Err(pyo3::exceptions::PyTypeError::new_err(
                "token_counter must be callable",
            ));
        }
        let err_cell: std::cell::RefCell<Option<PyErr>> = std::cell::RefCell::new(None);
        let py_counter = crate::memory::wire_agw2::FnTokenCounter(|text: &str| {
            if err_cell.borrow().is_some() {
                return usize::MAX;
            }
            match cb.call1((text,)) {
                Ok(res) => {
                    if res.is_instance_of::<pyo3::types::PyBool>() {
                        *err_cell.borrow_mut() = Some(pyo3::exceptions::PyTypeError::new_err(
                            "token_counter must return an integer, not bool",
                        ));
                        return usize::MAX;
                    }
                    match res.extract::<isize>() {
                        Ok(n) if n >= 0 => n as usize,
                        Ok(_) => {
                            *err_cell.borrow_mut() = Some(pyo3::exceptions::PyValueError::new_err(
                                "token_counter must return a non-negative integer",
                            ));
                            usize::MAX
                        }
                        Err(err) => {
                            *err_cell.borrow_mut() = Some(err);
                            usize::MAX
                        }
                    }
                }
                Err(err) => {
                    *err_cell.borrow_mut() = Some(err);
                    usize::MAX
                }
            }
        });
        let result = crate::memory::wire_agw2::encode_agw2_with_counter(
            graph,
            mode,
            max_tokens,
            &py_counter,
        );
        if let Some(err) = err_cell.into_inner() {
            return Err(err);
        }
        Ok(result)
    } else {
        Ok(py.detach(move || {
            crate::memory::wire_agw2::encode_agw2_with_counter(
                graph,
                mode,
                max_tokens,
                &crate::memory::wire_agw2::Utf8ByteCeilingCounter,
            )
        }))
    }
}

#[pyfunction]
#[pyo3(signature = (handle_id, query, top_k=10, depth=2, max_tokens=Some(1024), wire_mode="c".to_string(), at_timestamp_ms=None, token_counter=None))]
pub fn aegis_hypergraph_query_agw2(
    py: Python<'_>,
    handle_id: u64,
    query: String,
    top_k: usize,
    depth: u8,
    max_tokens: Option<usize>,
    wire_mode: String,
    at_timestamp_ms: Option<u64>,
    token_counter: Option<Py<PyAny>>,
) -> PyResult<String> {
    #[derive(serde::Serialize)]
    struct QueryResponse {
        schema: &'static str,
        authority: &'static str,
        wire: String,
        clipped: Agw2ClipJson,
        hits: Vec<crate::memory::hypergraph::HybridRetrievalHit>,
    }
    let mode = parse_agw2_mode_arg(&wire_mode)?;
    if token_counter.is_none() {
        return py.detach(move || {
            py_safe(move || {
                let (sub, hits) = {
                    let arc = lookup_hypergraph_handle(handle_id)?;
                    let engine = arc.lock();
                    engine.query_agw2_subgraph(&query, top_k, depth, at_timestamp_ms)
                };
                let (wire, clip) = crate::memory::wire_agw2::encode_agw2_with_counter(
                    &sub,
                    mode,
                    max_tokens,
                    &crate::memory::wire_agw2::Utf8ByteCeilingCounter,
                );
                serde_json::to_string(&QueryResponse {
                    schema: "aegis-graph-wire-v2",
                    authority: "rust_native_stateful",
                    wire,
                    clipped: Agw2ClipJson {
                        dropped_nodes: clip.dropped_nodes,
                        dropped_edges: clip.dropped_edges,
                        dropped_hyperedges: clip.dropped_hyperedges,
                    },
                    hits,
                })
                .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
            })?
        });
    }
    let (sub, hits) = py.detach(move || {
        py_safe(move || {
            let arc = lookup_hypergraph_handle(handle_id)?;
            let engine = arc.lock();
            Ok::<_, PyErr>(engine.query_agw2_subgraph(&query, top_k, depth, at_timestamp_ms))
        })?
    })?;
    let (wire, clip) =
        encode_agw2_with_optional_py_counter(py, &sub, mode, max_tokens, token_counter)?;
    serde_json::to_string(&QueryResponse {
        schema: "aegis-graph-wire-v2",
        authority: "rust_native_stateful",
        wire,
        clipped: Agw2ClipJson {
            dropped_nodes: clip.dropped_nodes,
            dropped_edges: clip.dropped_edges,
            dropped_hyperedges: clip.dropped_hyperedges,
        },
        hits,
    })
    .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(signature = (handle_id, changed_paths, max_hops=2, max_tokens=Some(1024), wire_mode="c".to_string(), at_timestamp_ms=None, token_counter=None))]
pub fn aegis_hypergraph_impact_agw2(
    py: Python<'_>,
    handle_id: u64,
    changed_paths: Vec<String>,
    max_hops: u8,
    max_tokens: Option<usize>,
    wire_mode: String,
    at_timestamp_ms: Option<u64>,
    token_counter: Option<Py<PyAny>>,
) -> PyResult<String> {
    let mode = parse_agw2_mode_arg(&wire_mode)?;
    let (sub, affected) = py.detach(move || {
        py_safe(move || {
            let arc = lookup_hypergraph_handle(handle_id)?;
            let engine = arc.lock();
            Ok::<_, PyErr>(engine.graph.impact_agw2_subgraph(
                &changed_paths,
                max_hops,
                at_timestamp_ms,
            ))
        })?
    })?;
    let (wire, clip) =
        encode_agw2_with_optional_py_counter(py, &sub, mode, max_tokens, token_counter)?;
    #[derive(serde::Serialize)]
    struct ImpactResponse {
        schema: &'static str,
        authority: &'static str,
        wire: String,
        clipped: Agw2ClipJson,
        affected_nodes: Vec<crate::memory::hypergraph::AffectedNodeEntry>,
    }
    serde_json::to_string(&ImpactResponse {
        schema: "aegis-graph-wire-v2",
        authority: "rust_native_stateful",
        wire,
        clipped: Agw2ClipJson {
            dropped_nodes: clip.dropped_nodes,
            dropped_edges: clip.dropped_edges,
            dropped_hyperedges: clip.dropped_hyperedges,
        },
        affected_nodes: affected,
    })
    .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(signature = (handle_id, src_id, dst_id, max_hops=6, max_tokens=Some(1024), wire_mode="c".to_string(), at_timestamp_ms=None, token_counter=None))]
pub fn aegis_hypergraph_path_agw2(
    py: Python<'_>,
    handle_id: u64,
    src_id: u128,
    dst_id: u128,
    max_hops: u8,
    max_tokens: Option<usize>,
    wire_mode: String,
    at_timestamp_ms: Option<u64>,
    token_counter: Option<Py<PyAny>>,
) -> PyResult<String> {
    let mode = parse_agw2_mode_arg(&wire_mode)?;
    let found = py.detach(move || {
        py_safe(move || {
            let arc = lookup_hypergraph_handle(handle_id)?;
            let engine = arc.lock();
            Ok::<_, PyErr>(engine.graph.path_agw2_subgraph(
                src_id,
                dst_id,
                max_hops,
                at_timestamp_ms,
            ))
        })?
    })?;
    #[derive(serde::Serialize)]
    struct PathResponse {
        schema: &'static str,
        authority: &'static str,
        found: bool,
        hop_count: usize,
        wire: String,
        path_node_ids: Vec<u128>,
        clipped: Agw2ClipJson,
    }
    let resp = match found {
        Some((sub, path_nodes)) => {
            let (wire, clip) =
                encode_agw2_with_optional_py_counter(py, &sub, mode, max_tokens, token_counter)?;
            PathResponse {
                schema: "aegis-graph-wire-v2",
                authority: "rust_native_stateful",
                found: true,
                hop_count: path_nodes.len().saturating_sub(1),
                wire,
                path_node_ids: path_nodes,
                clipped: Agw2ClipJson {
                    dropped_nodes: clip.dropped_nodes,
                    dropped_edges: clip.dropped_edges,
                    dropped_hyperedges: clip.dropped_hyperedges,
                },
            }
        }
        None => {
            let empty = crate::memory::wire_agw2::Agw2Graph::default();
            let (wire, clip) =
                encode_agw2_with_optional_py_counter(py, &empty, mode, max_tokens, token_counter)?;
            PathResponse {
                schema: "aegis-graph-wire-v2",
                authority: "rust_native_stateful",
                found: false,
                hop_count: 0,
                wire,
                path_node_ids: Vec::new(),
                clipped: Agw2ClipJson {
                    dropped_nodes: clip.dropped_nodes,
                    dropped_edges: clip.dropped_edges,
                    dropped_hyperedges: clip.dropped_hyperedges,
                },
            }
        }
    };
    serde_json::to_string(&resp)
        .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
pub fn aegis_hypergraph_stats(py: Python<'_>, handle_id: u64) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let arc = lookup_hypergraph_handle(handle_id)?;
            let engine = arc.lock();
            let god_nodes = engine.graph.god_nodes(5);
            let surprising = engine.graph.surprising_connections(5);
            #[derive(serde::Serialize)]
            struct StatsResponse {
                schema: &'static str,
                authority: &'static str,
                node_count: usize,
                hyperedge_count: usize,
                indexed_files: usize,
                revision: u64,
                csr_live_nodes: usize,
                god_nodes: Vec<crate::memory::hypergraph::GodNodeEntry>,
                surprising_count: usize,
            }
            serde_json::to_string(&StatsResponse {
                schema: "aegis-hypergraph-stats-v2",
                authority: "rust_native_stateful",
                node_count: engine.graph.node_count(),
                hyperedge_count: engine.graph.hyperedge_count(),
                indexed_files: engine.file_manifest.len(),
                revision: engine.revision,
                csr_live_nodes: engine.csr_lsm.live_node_count(),
                god_nodes,
                surprising_count: surprising.len(),
            })
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
        })?
    })
}

#[pyfunction]
pub fn aegis_hypergraph_close(py: Python<'_>, handle_id: u64) -> PyResult<bool> {
    py.detach(move || {
        py_safe(move || {
            let map = stateful_hypergraph_registry();
            Ok(map.lock().remove(&handle_id).is_some())
        })?
    })
}

#[pyfunction]
pub fn aegis_hypergraph_node_json(
    py: Python<'_>,
    handle_id: u64,
    node_id: u128,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let arc = lookup_hypergraph_handle(handle_id)?;
            let engine = arc.lock();
            let node = engine.graph.get_node(node_id).ok_or_else(|| {
                pyo3::exceptions::PyKeyError::new_err(format!("unknown graph node_id: {node_id}"))
            })?;
            #[derive(serde::Serialize)]
            struct NodeResponse {
                schema: &'static str,
                authority: &'static str,
                node_id: String,
                label: String,
                kind: String,
                source_file: Option<String>,
                summary: String,
                community_id: Option<u32>,
                lifecycle_rank: u8,
            }
            serde_json::to_string(&NodeResponse {
                schema: "aegis-hypergraph-node-v2",
                authority: "rust_native_stateful",
                node_id: node.node_id.to_string(),
                label: node.label.clone(),
                kind: format!("{:?}", node.kind).to_ascii_lowercase(),
                source_file: node.normalized_source_file(),
                summary: node.summary.clone(),
                community_id: node.community_id,
                lifecycle_rank: node.lifecycle_rank,
            })
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (handle_id, node_id, depth=1, max_tokens=Some(1024), wire_mode="c".to_string(), token_counter=None))]
pub fn aegis_hypergraph_neighbors_agw2(
    py: Python<'_>,
    handle_id: u64,
    node_id: u128,
    depth: u8,
    max_tokens: Option<usize>,
    wire_mode: String,
    token_counter: Option<Py<PyAny>>,
) -> PyResult<String> {
    let mode = parse_agw2_mode_arg(&wire_mode)?;
    let sub = py.detach(move || {
        py_safe(move || {
            let arc = lookup_hypergraph_handle(handle_id)?;
            let engine = arc.lock();
            engine
                .neighbors_agw2_subgraph(node_id, depth)
                .ok_or_else(|| {
                    pyo3::exceptions::PyKeyError::new_err(format!(
                        "unknown graph node_id: {node_id}"
                    ))
                })
        })?
    })?;
    let (wire, clip) =
        encode_agw2_with_optional_py_counter(py, &sub, mode, max_tokens, token_counter)?;
    #[derive(serde::Serialize)]
    struct NeighborsResponse {
        schema: &'static str,
        authority: &'static str,
        format: &'static str,
        mode: &'static str,
        wire: String,
        clipped: Agw2ClipJson,
    }
    serde_json::to_string(&NeighborsResponse {
        schema: "aegis-graph-wire-v2",
        authority: "rust_native_stateful",
        format: "agw2",
        mode: if mode == crate::memory::wire_agw2::Agw2Mode::Full {
            "full"
        } else {
            "compact"
        },
        wire,
        clipped: Agw2ClipJson {
            dropped_nodes: clip.dropped_nodes,
            dropped_edges: clip.dropped_edges,
            dropped_hyperedges: clip.dropped_hyperedges,
        },
    })
    .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(signature = (handle_id, community_id, max_tokens=Some(1024), wire_mode="c".to_string(), token_counter=None))]
pub fn aegis_hypergraph_community_agw2(
    py: Python<'_>,
    handle_id: u64,
    community_id: u32,
    max_tokens: Option<usize>,
    wire_mode: String,
    token_counter: Option<Py<PyAny>>,
) -> PyResult<String> {
    let mode = parse_agw2_mode_arg(&wire_mode)?;
    let (sub, member_count) = py.detach(move || {
        py_safe(move || {
            let arc = lookup_hypergraph_handle(handle_id)?;
            let engine = arc.lock();
            Ok::<_, PyErr>(engine.community_agw2_subgraph(community_id))
        })?
    })?;
    let (wire, clip) =
        encode_agw2_with_optional_py_counter(py, &sub, mode, max_tokens, token_counter)?;
    #[derive(serde::Serialize)]
    struct CommunityResponse {
        schema: &'static str,
        authority: &'static str,
        format: &'static str,
        mode: &'static str,
        community_id: u32,
        member_count: usize,
        wire: String,
        clipped: Agw2ClipJson,
    }
    serde_json::to_string(&CommunityResponse {
        schema: "aegis-graph-wire-v2",
        authority: "rust_native_stateful",
        format: "agw2",
        mode: if mode == crate::memory::wire_agw2::Agw2Mode::Full {
            "full"
        } else {
            "compact"
        },
        community_id,
        member_count,
        wire,
        clipped: Agw2ClipJson {
            dropped_nodes: clip.dropped_nodes,
            dropped_edges: clip.dropped_edges,
            dropped_hyperedges: clip.dropped_hyperedges,
        },
    })
    .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
#[pyo3(signature = (payload_json, mode="c".to_string(), max_tokens=None, token_counter=None))]
pub fn aegis_agw2_encode_json(
    py: Python<'_>,
    payload_json: String,
    mode: String,
    max_tokens: Option<usize>,
    token_counter: Option<Py<PyAny>>,
) -> PyResult<String> {
    let parsed_mode = parse_agw2_mode_arg(&mode)?;
    let graph = py.detach(move || {
        py_safe(move || {
            if payload_json.len() > 16 * 1024 * 1024 {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "agw2 encode payload exceeds 16 MiB bound",
                ));
            }
            #[derive(serde::Deserialize)]
            struct NodeIn {
                #[serde(default)]
                id: String,
                #[serde(default)]
                label: String,
                #[serde(default = "default_kind")]
                kind: String,
                #[serde(default)]
                source_file: String,
                #[serde(default)]
                loc: String,
                #[serde(default)]
                community: Option<u32>,
                #[serde(default)]
                priority: f64,
            }
            fn default_kind() -> String {
                "concept".to_string()
            }
            fn default_prov() -> String {
                "EXTRACTED".to_string()
            }
            fn default_one_f32() -> f32 {
                1.0
            }
            #[derive(serde::Deserialize)]
            struct EdgeIn {
                src_idx: usize,
                tgt_idx: usize,
                relation: String,
                #[serde(default = "default_prov")]
                provenance: String,
                #[serde(default = "default_one_f32")]
                confidence: f32,
                #[serde(default = "default_one_f32")]
                weight: f32,
                #[serde(default)]
                loc: String,
            }
            #[derive(serde::Deserialize)]
            struct HyperedgeIn {
                id: String,
                sources: Vec<usize>,
                relation: String,
                targets: Vec<usize>,
                #[serde(default = "default_prov")]
                provenance: String,
                #[serde(default = "default_one_f32")]
                confidence: f32,
                #[serde(default = "default_one_f32")]
                weight: f32,
            }
            #[derive(serde::Deserialize)]
            struct GraphIn {
                #[serde(default)]
                nodes: Vec<NodeIn>,
                #[serde(default)]
                edges: Vec<EdgeIn>,
                #[serde(default)]
                hyperedges: Vec<HyperedgeIn>,
            }
            fn parse_prov(raw: &str) -> PyResult<crate::memory::frame::EdgeProvenance> {
                match raw.trim().to_ascii_uppercase().as_str() {
                    "EXTRACTED" | "E" => Ok(crate::memory::frame::EdgeProvenance::Extracted),
                    "INFERRED" | "I" => Ok(crate::memory::frame::EdgeProvenance::Inferred),
                    "AMBIGUOUS" | "A" => Ok(crate::memory::frame::EdgeProvenance::Ambiguous),
                    _ => Err(pyo3::exceptions::PyValueError::new_err(format!(
                        "invalid provenance: {raw}"
                    ))),
                }
            }
            let input: GraphIn = serde_json::from_str(&payload_json).map_err(|e| {
                pyo3::exceptions::PyValueError::new_err(format!("invalid agw2 JSON: {e}"))
            })?;
            let nodes = input
                .nodes
                .into_iter()
                .map(|n| crate::memory::wire_agw2::Agw2Node {
                    id: n.id,
                    label: n.label,
                    kind: n.kind,
                    source_file: n.source_file,
                    loc: n.loc,
                    community: n.community,
                    priority: n.priority,
                })
                .collect();
            let mut edges = Vec::with_capacity(input.edges.len());
            for e in input.edges {
                edges.push(crate::memory::wire_agw2::Agw2Edge {
                    src_idx: e.src_idx,
                    tgt_idx: e.tgt_idx,
                    relation: e.relation,
                    provenance: parse_prov(&e.provenance)?,
                    confidence: e.confidence,
                    weight: e.weight,
                    loc: e.loc,
                });
            }
            let mut hyperedges = Vec::with_capacity(input.hyperedges.len());
            for h in input.hyperedges {
                hyperedges.push(crate::memory::wire_agw2::Agw2Hyperedge {
                    id: h.id,
                    sources: h.sources,
                    relation: h.relation,
                    targets: h.targets,
                    provenance: parse_prov(&h.provenance)?,
                    confidence: h.confidence,
                    weight: h.weight,
                });
            }
            Ok::<_, PyErr>(crate::memory::wire_agw2::Agw2Graph {
                nodes,
                edges,
                hyperedges,
            })
        })?
    })?;
    let (wire, clip) =
        encode_agw2_with_optional_py_counter(py, &graph, parsed_mode, max_tokens, token_counter)?;
    #[derive(serde::Serialize)]
    struct EncodeResponse {
        schema: &'static str,
        authority: &'static str,
        mode: &'static str,
        wire: String,
        clipped: Agw2ClipJson,
    }
    serde_json::to_string(&EncodeResponse {
        schema: "aegis-graph-wire-v2",
        authority: "rust_native",
        mode: if parsed_mode == crate::memory::wire_agw2::Agw2Mode::Full {
            "full"
        } else {
            "compact"
        },
        wire,
        clipped: Agw2ClipJson {
            dropped_nodes: clip.dropped_nodes,
            dropped_edges: clip.dropped_edges,
            dropped_hyperedges: clip.dropped_hyperedges,
        },
    })
    .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
}

#[pyfunction]
pub fn aegis_agw2_decode_json(py: Python<'_>, wire: String) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            if wire.len() > crate::memory::wire_agw2::MAX_AGW2_WIRE_BYTES {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "agw2 wire payload exceeds maximum byte limit",
                ));
            }
            let decoded = crate::memory::wire_agw2::decode_agw2(&wire)
                .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
            let nodes: Vec<serde_json::Value> = decoded
                .graph
                .nodes
                .iter()
                .map(|n| {
                    serde_json::json!({
                        "id": n.id,
                        "label": n.label,
                        "kind": n.kind,
                        "source_file": n.source_file,
                        "loc": n.loc,
                        "community": n.community,
                    })
                })
                .collect();
            let edges: Vec<serde_json::Value> = decoded
                .graph
                .edges
                .iter()
                .map(|e| {
                    serde_json::json!({
                        "src_idx": e.src_idx,
                        "tgt_idx": e.tgt_idx,
                        "relation": e.relation,
                        "provenance": e.provenance,
                        "confidence": e.confidence,
                        "weight": e.weight,
                        "loc": e.loc,
                    })
                })
                .collect();
            let hyperedges: Vec<serde_json::Value> = decoded
                .graph
                .hyperedges
                .iter()
                .map(|h| {
                    serde_json::json!({
                        "id": h.id,
                        "sources": h.sources,
                        "relation": h.relation,
                        "targets": h.targets,
                        "provenance": h.provenance,
                        "confidence": h.confidence,
                        "weight": h.weight,
                    })
                })
                .collect();
            serde_json::to_string(&serde_json::json!({
                "mode": decoded.mode.as_code(),
                "nodes": nodes,
                "edges": edges,
                "hyperedges": hyperedges,
                "clipped": {
                    "dropped_nodes": decoded.clipped.dropped_nodes,
                    "dropped_edges": decoded.clipped.dropped_edges,
                    "dropped_hyperedges": decoded.clipped.dropped_hyperedges,
                },
            }))
            .map_err(|e| pyo3::exceptions::PyRuntimeError::new_err(e.to_string()))
        })?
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

    #[test]
    fn memory_subject_binds_to_session_profile_and_rejects_spoofing() {
        assert_eq!(
            super::bind_memory_subject(None, "session-alice").unwrap(),
            "session-alice"
        );
        assert_eq!(
            super::bind_memory_subject(Some("session-alice"), "session-alice").unwrap(),
            "session-alice"
        );
        assert_eq!(
            super::bind_memory_subject(Some("owner-bob"), "session-alice"),
            Err((
                true,
                "subject_id must match the authenticated session profile"
            ))
        );
        assert_eq!(
            super::bind_memory_subject(Some("   "), "session-alice"),
            Err((false, "subject_id must be non-empty when provided"))
        );
    }

    #[test]
    fn stateful_hypergraph_handle_and_delta_limits_fail_closed() {
        assert!(super::check_stateful_handle_capacity(0).is_ok());
        assert!(
            super::check_stateful_handle_capacity(super::MAX_STATEFUL_HYPERGRAPH_HANDLES - 1)
                .is_ok()
        );
        assert!(
            super::check_stateful_handle_capacity(super::MAX_STATEFUL_HYPERGRAPH_HANDLES).is_err()
        );
        assert!(super::validate_hypergraph_delta_limits(1024, 100, 200, 10, 10).is_ok());
        assert!(
            super::validate_hypergraph_delta_limits(
                super::MAX_HYPERGRAPH_DELTA_JSON_BYTES + 1,
                0,
                0,
                0,
                0
            )
            .is_err()
        );
        assert!(
            super::validate_hypergraph_delta_limits(
                1024,
                super::MAX_HYPERGRAPH_DELTA_NODES + 1,
                0,
                0,
                0
            )
            .is_err()
        );
        assert!(
            super::validate_hypergraph_delta_limits(
                1024,
                0,
                super::MAX_HYPERGRAPH_DELTA_EDGES + 1,
                0,
                0
            )
            .is_err()
        );
        assert!(
            super::validate_hypergraph_delta_limits(
                1024,
                0,
                0,
                super::MAX_HYPERGRAPH_DELTA_REMOVALS + 1,
                0
            )
            .is_err()
        );
    }
}
