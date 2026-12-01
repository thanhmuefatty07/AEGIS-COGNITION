//! PyO3 bindings for the local connection/model catalog.

use super::{get_connection_repository, py_safe};
use pyo3::prelude::*;

fn connection_json(record: &crate::connections::ConnectionRecord) -> serde_json::Value {
    serde_json::json!({
        "connection_id": record.connection_id,
        "provider_kind": record.provider_kind,
        "endpoint": record.endpoint,
        "protocol": record.protocol,
        "secret_ref": record.secret_ref,
        "enabled": record.enabled,
        "revision": record.revision,
        "updated_at_ms": record.updated_at_ms,
    })
}

fn model_json(record: &crate::connections::ModelDescriptorRecord) -> serde_json::Value {
    serde_json::json!({
        "connection_id": record.connection_id,
        "model_id": record.model_id,
        "family": record.family,
        "capabilities": record.capabilities,
        "context_limit": record.context_limit,
        "output_limit": record.output_limit,
        "source": record.source,
        "revision": record.revision,
        "observed_at_ms": record.observed_at_ms,
    })
}

fn egress_json(record: &crate::connections::EgressGrantRecord) -> serde_json::Value {
    serde_json::json!({
        "grant_id": record.grant_id,
        "workspace_id": record.workspace_id,
        "owner_id": record.owner_id,
        "connection_id": record.connection_id,
        "connection_revision": record.connection_revision,
        "data_class": record.data_class,
        "operation": record.operation,
        "expires_at_ms": record.expires_at_ms,
        "revision": record.revision,
        "updated_at_ms": record.updated_at_ms,
        "revoked_at_ms": record.revoked_at_ms,
    })
}

#[pyfunction]
#[pyo3(signature = (connection_id, provider_kind, endpoint, protocol, secret_ref=None, enabled=true, expected_revision=None, updated_at_ms=0u64))]
pub fn aegis_upsert_connection(
    py: Python<'_>,
    connection_id: String,
    provider_kind: String,
    endpoint: String,
    protocol: String,
    secret_ref: Option<String>,
    enabled: bool,
    expected_revision: Option<u64>,
    updated_at_ms: u64,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let repository = get_connection_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Connection repository init failed: {error}"
                ))
            })?;
            let record = repository
                .lock()
                .upsert_connection(
                    &connection_id,
                    &provider_kind,
                    &endpoint,
                    &protocol,
                    secret_ref.as_deref(),
                    enabled,
                    expected_revision,
                    updated_at_ms,
                )
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Connection upsert failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-connection-record-v1",
                "status": "committed",
                "record": connection_json(&record),
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
pub fn aegis_list_connections(py: Python<'_>) -> PyResult<String> {
    py.detach(move || {
        py_safe(|| {
            let repository = get_connection_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Connection repository init failed: {error}"
                ))
            })?;
            let records = repository.lock().list_connections().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Connection list failed: {error:?}"
                ))
            })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-connection-list-v1",
                "count": records.len(),
                "records": records.iter().map(connection_json).collect::<Vec<_>>(),
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
pub fn aegis_revoke_connection(
    py: Python<'_>,
    connection_id: String,
    expected_revision: u64,
    updated_at_ms: u64,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let repository = get_connection_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Connection repository init failed: {error}"
                ))
            })?;
            let record = repository
                .lock()
                .revoke_connection(&connection_id, expected_revision, updated_at_ms)
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Connection revoke failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-connection-record-v1",
                "status": "revoked",
                "record": connection_json(&record),
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (connection_id, model_id, family=None, capabilities_json="[]".to_string(), context_limit=None, output_limit=None, source="manual".to_string(), expected_revision=None, observed_at_ms=0u64))]
pub fn aegis_upsert_model_descriptor(
    py: Python<'_>,
    connection_id: String,
    model_id: String,
    family: Option<String>,
    capabilities_json: String,
    context_limit: Option<u64>,
    output_limit: Option<u64>,
    source: String,
    expected_revision: Option<u64>,
    observed_at_ms: u64,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let capabilities: Vec<String> =
                serde_json::from_str(&capabilities_json).map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "capabilities_json must be an array of strings: {error}"
                    ))
                })?;
            let repository = get_connection_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Connection repository init failed: {error}"
                ))
            })?;
            let record = repository
                .lock()
                .upsert_model(
                    &connection_id,
                    &model_id,
                    family.as_deref(),
                    &capabilities,
                    context_limit,
                    output_limit,
                    &source,
                    expected_revision,
                    observed_at_ms,
                )
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Model descriptor upsert failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-model-descriptor-v1",
                "status": "committed",
                "record": model_json(&record),
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
pub fn aegis_list_model_descriptors(py: Python<'_>, connection_id: String) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let repository = get_connection_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Connection repository init failed: {error}"
                ))
            })?;
            let records = repository
                .lock()
                .list_models(&connection_id)
                .map_err(|error| {
                    pyo3::exceptions::PyRuntimeError::new_err(format!(
                        "Model descriptor list failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-model-descriptor-list-v1",
                "connection_id": connection_id,
                "count": records.len(),
                "records": records.iter().map(model_json).collect::<Vec<_>>(),
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
pub fn aegis_remove_model_descriptor(
    py: Python<'_>,
    connection_id: String,
    model_id: String,
    expected_revision: u64,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let repository = get_connection_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Connection repository init failed: {error}"
                ))
            })?;
            let removed = repository
                .lock()
                .remove_model(&connection_id, &model_id, expected_revision)
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Model descriptor removal failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-model-descriptor-remove-v1",
                "connection_id": connection_id,
                "model_id": model_id,
                "removed": removed,
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (workspace_id, owner_id, connection_id, data_class, operation))]
pub fn aegis_get_connection_egress(
    py: Python<'_>,
    workspace_id: String,
    owner_id: String,
    connection_id: String,
    data_class: String,
    operation: String,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let repository = get_connection_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Connection repository init failed: {error}"
                ))
            })?;
            let record = repository
                .lock()
                .get_egress_grant(
                    &workspace_id,
                    &owner_id,
                    &connection_id,
                    &data_class,
                    &operation,
                )
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Egress grant lookup failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-egress-grant-v1",
                "workspace_id": workspace_id,
                "owner_id": owner_id,
                "connection_id": connection_id,
                "data_class": data_class,
                "operation": operation,
                "record": record.as_ref().map(egress_json),
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (workspace_id, owner_id, grant_id, connection_id, data_class, operation, expires_at_ms=None, expected_revision=None, updated_at_ms=0u64))]
pub fn aegis_grant_connection_egress(
    py: Python<'_>,
    workspace_id: String,
    owner_id: String,
    grant_id: String,
    connection_id: String,
    data_class: String,
    operation: String,
    expires_at_ms: Option<u64>,
    expected_revision: Option<u64>,
    updated_at_ms: u64,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let repository = get_connection_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Connection repository init failed: {error}"
                ))
            })?;
            let record = repository
                .lock()
                .grant_egress(
                    &workspace_id,
                    &owner_id,
                    &grant_id,
                    &connection_id,
                    &data_class,
                    &operation,
                    expires_at_ms,
                    expected_revision,
                    updated_at_ms,
                )
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Egress grant failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-egress-grant-v1",
                "status": "committed",
                "record": egress_json(&record),
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (workspace_id, owner_id, grant_id, expected_revision, revoked_at_ms=0u64))]
pub fn aegis_revoke_connection_egress(
    py: Python<'_>,
    workspace_id: String,
    owner_id: String,
    grant_id: String,
    expected_revision: u64,
    revoked_at_ms: u64,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let repository = get_connection_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Connection repository init failed: {error}"
                ))
            })?;
            let record = repository
                .lock()
                .revoke_egress(
                    &workspace_id,
                    &owner_id,
                    &grant_id,
                    expected_revision,
                    revoked_at_ms,
                )
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Egress revoke failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-egress-grant-v1",
                "status": "revoked",
                "record": egress_json(&record),
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (workspace_id, owner_id, connection_id, data_class, operation, now_ms=0u64))]
pub fn aegis_check_connection_egress(
    py: Python<'_>,
    workspace_id: String,
    owner_id: String,
    connection_id: String,
    data_class: String,
    operation: String,
    now_ms: u64,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let repository = get_connection_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Connection repository init failed: {error}"
                ))
            })?;
            let allowed = repository
                .lock()
                .egress_allowed(
                    &workspace_id,
                    &owner_id,
                    &connection_id,
                    &data_class,
                    &operation,
                    now_ms,
                )
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Egress check failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-egress-check-v1",
                "workspace_id": workspace_id,
                "owner_id": owner_id,
                "connection_id": connection_id,
                "data_class": data_class,
                "operation": operation,
                "now_ms": now_ms,
                "allowed": allowed,
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

fn pool_meta_json(meta: &crate::connections::ConnectionPoolMetadata) -> serde_json::Value {
    serde_json::json!({
        "connection_id": meta.connection_id,
        "auth_mode": meta.auth_mode,
        "pool_group": meta.pool_group,
        "priority": meta.priority,
        "token_generation": meta.token_generation,
        "health_state": meta.health_state,
        "expires_at_ms": meta.expires_at_ms,
        "cooldown_until_ms": meta.cooldown_until_ms,
        "failure_tier": meta.failure_tier,
        "egress_proxy_url": meta.egress_proxy_url,
    })
}

#[pyfunction]
#[pyo3(signature = (connection_id, auth_mode, pool_group="default".to_string(), priority=100, health_state="active".to_string(), egress_proxy_url=None, updated_at_ms=0u64))]
pub fn aegis_update_connection_pool_meta(
    py: Python<'_>,
    connection_id: String,
    auth_mode: String,
    pool_group: String,
    priority: i64,
    health_state: String,
    egress_proxy_url: Option<String>,
    updated_at_ms: u64,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let repository = get_connection_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Connection repository init failed: {error}"
                ))
            })?;
            let effective_ts = if updated_at_ms == 0 {
                crate::memory::hypergraph::utc_now_ms()
            } else {
                updated_at_ms
            };
            let meta = repository
                .lock()
                .update_connection_pool_meta(
                    &connection_id,
                    &auth_mode,
                    &pool_group,
                    priority,
                    &health_state,
                    egress_proxy_url.as_deref(),
                    effective_ts,
                )
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Connection pool metadata update failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-connection-pool-meta-v1",
                "record": pool_meta_json(&meta),
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (connection_id, expected_generation, new_expires_at_ms=None, now_ms=0u64))]
pub fn aegis_advance_connection_token_generation(
    py: Python<'_>,
    connection_id: String,
    expected_generation: u64,
    new_expires_at_ms: Option<u64>,
    now_ms: u64,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let repository = get_connection_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Connection repository init failed: {error}"
                ))
            })?;
            let effective_now = if now_ms == 0 {
                crate::memory::hypergraph::utc_now_ms()
            } else {
                now_ms
            };
            let next_generation = repository
                .lock()
                .advance_token_generation(
                    &connection_id,
                    expected_generation,
                    new_expires_at_ms,
                    effective_now,
                )
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Token generation advance failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-token-generation-v1",
                "connection_id": connection_id,
                "token_generation": next_generation,
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (connection_id, failure_tier, now_ms, override_cooldown_ms=None))]
pub fn aegis_record_connection_refresh_backoff(
    py: Python<'_>,
    connection_id: String,
    failure_tier: String,
    now_ms: u64,
    override_cooldown_ms: Option<u64>,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let repository = get_connection_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Connection repository init failed: {error}"
                ))
            })?;
            let cooldown_until_ms = repository
                .lock()
                .record_refresh_backoff(&connection_id, &failure_tier, now_ms, override_cooldown_ms)
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Refresh backoff failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-refresh-backoff-v1",
                "connection_id": connection_id,
                "failure_tier": failure_tier,
                "cooldown_until_ms": cooldown_until_ms,
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
pub fn aegis_select_pool_connection(
    py: Python<'_>,
    pool_group: String,
    now_ms: u64,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let repository = get_connection_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Connection repository init failed: {error}"
                ))
            })?;
            let selected = repository
                .lock()
                .select_pool_connection(&pool_group, now_ms)
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Pool selection failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-pool-selection-v1",
                "pool_group": pool_group,
                "selected": selected.as_ref().map(pool_meta_json),
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (session_id, pool_group, connection_id, continuation_checkpoint=None, now_ms=0u64))]
pub fn aegis_bind_session_affinity(
    py: Python<'_>,
    session_id: String,
    pool_group: String,
    connection_id: String,
    continuation_checkpoint: Option<Vec<u8>>,
    now_ms: u64,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let repository = get_connection_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Connection repository init failed: {error}"
                ))
            })?;
            let effective_now = if now_ms == 0 {
                crate::memory::hypergraph::utc_now_ms()
            } else {
                now_ms
            };
            let rec = repository
                .lock()
                .bind_session_affinity(
                    &session_id,
                    &pool_group,
                    &connection_id,
                    continuation_checkpoint.as_deref(),
                    effective_now,
                )
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Session affinity bind failed: {error:?}"
                    ))
                })?;
            serde_json::to_string(&serde_json::json!({
                "schema": "aegis-session-affinity-v1",
                "session_id": rec.session_id,
                "pool_group": rec.pool_group,
                "connection_id": rec.connection_id,
                "token_generation": rec.token_generation,
                "checkpoint_bytes": rec.checkpoint_bytes,
                "updated_at_ms": rec.updated_at_ms,
            }))
            .map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

#[pyfunction]
pub fn aegis_resolve_session_affinity(
    py: Python<'_>,
    session_id: String,
    now_ms: u64,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let repository = get_connection_repository().map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!(
                    "Connection repository init failed: {error}"
                ))
            })?;
            let res = repository
                .lock()
                .resolve_session_affinity(&session_id, now_ms)
                .map_err(|error| {
                    pyo3::exceptions::PyValueError::new_err(format!(
                        "Session affinity resolve failed: {error:?}"
                    ))
                })?;
            let body = match res {
                crate::connections::SessionAffinityResolution::Bound {
                    connection_id,
                    token_generation,
                } => serde_json::json!({
                    "schema": "aegis-session-affinity-resolution-v1",
                    "status": "bound",
                    "connection_id": connection_id,
                    "token_generation": token_generation,
                }),
                crate::connections::SessionAffinityResolution::PortableFailover {
                    previous_connection_id,
                    connection_id,
                    token_generation,
                    checkpoint_bytes,
                } => serde_json::json!({
                    "schema": "aegis-session-affinity-resolution-v1",
                    "status": "portable_failover",
                    "previous_connection_id": previous_connection_id,
                    "connection_id": connection_id,
                    "token_generation": token_generation,
                    "checkpoint_bytes": checkpoint_bytes,
                }),
                crate::connections::SessionAffinityResolution::AccountBindingUnavailable {
                    status_code,
                    reason,
                } => serde_json::json!({
                    "schema": "aegis-session-affinity-resolution-v1",
                    "status": "account_binding_unavailable",
                    "status_code": status_code,
                    "reason": reason,
                }),
            };
            serde_json::to_string(&body).map_err(|error| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {error}"))
            })
        })?
    })
}

// ── Pure-Rust Auth / Token Keeper Core PyO3 Bindings ─────────────────────────

#[pyclass(name = "AegisCancellationToken", frozen)]
pub struct PyCancellationToken {
    inner: crate::auth_keeper::CancellationToken,
}

#[pymethods]
impl PyCancellationToken {
    #[new]
    #[pyo3(signature = (generation=1u64))]
    pub fn new(generation: u64) -> Self {
        Self {
            inner: crate::auth_keeper::CancellationToken::new(generation),
        }
    }

    #[getter]
    pub fn generation(&self) -> u64 {
        self.inner.generation()
    }

    #[getter]
    pub fn is_cancelled(&self) -> bool {
        self.inner.is_cancelled()
    }

    pub fn cancel(&self) -> u64 {
        self.inner.cancel()
    }

    pub fn reset_for_new_attempt(&self) -> u64 {
        self.inner.reset_for_new_attempt()
    }

    pub fn is_stale(&self, observed_generation: u64) -> bool {
        self.inner.is_stale(observed_generation)
    }

    pub fn wait_or_cancel(&self, py: Python<'_>, seconds: f64) -> PyResult<bool> {
        let token = self.inner.clone();
        py.detach(move || py_safe(move || token.wait_or_cancel(seconds)))
    }
}

#[pyclass(name = "AegisInFlightGuard", frozen)]
pub struct PyInFlightGuard {
    guard: parking_lot::Mutex<Option<crate::auth_keeper::InFlightGuard>>,
}

#[pymethods]
impl PyInFlightGuard {
    pub fn release(&self) {
        if let Some(mut g) = self.guard.lock().take() {
            g.release();
        }
    }

    pub fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    #[pyo3(signature = (_exc_type=None, _exc_val=None, _exc_tb=None))]
    pub fn __exit__(
        &self,
        _exc_type: Option<Py<PyAny>>,
        _exc_val: Option<Py<PyAny>>,
        _exc_tb: Option<Py<PyAny>>,
    ) -> bool {
        self.release();
        false
    }
}

#[pyclass(name = "AegisInFlightRegistry", frozen)]
pub struct PyInFlightRegistry {
    inner: crate::auth_keeper::InFlightRegistry,
}

#[pymethods]
impl PyInFlightRegistry {
    #[new]
    pub fn new() -> Self {
        Self {
            inner: crate::auth_keeper::InFlightRegistry::new(),
        }
    }

    pub fn acquire(&self, py: Python<'_>, key: String) -> PyInFlightGuard {
        let reg = self.inner.clone();
        let guard = py.detach(move || reg.acquire(key));
        PyInFlightGuard {
            guard: parking_lot::Mutex::new(Some(guard)),
        }
    }

    pub fn active_count(&self) -> usize {
        self.inner.active_count()
    }
}

#[pyclass(name = "AegisCrossProcessFileLock", frozen)]
pub struct PyCrossProcessFileLock {
    lock: parking_lot::Mutex<Option<crate::auth_keeper::CrossProcessFileLock>>,
}

#[pymethods]
impl PyCrossProcessFileLock {
    #[new]
    #[pyo3(signature = (lock_path, timeout_seconds=30.0f64))]
    pub fn new(py: Python<'_>, lock_path: String, timeout_seconds: f64) -> PyResult<Self> {
        let acquired = py.detach(move || {
            py_safe(move || {
                crate::auth_keeper::CrossProcessFileLock::acquire(
                    std::path::Path::new(&lock_path),
                    timeout_seconds,
                )
            })
        })?;
        match acquired {
            Ok(guard) => Ok(Self {
                lock: parking_lot::Mutex::new(Some(guard)),
            }),
            Err(err) => {
                let encoded = serde_json::to_string(&err).unwrap_or_else(|_| err.message.clone());
                Err(pyo3::exceptions::PyRuntimeError::new_err(encoded))
            }
        }
    }

    pub fn release(&self) {
        if let Some(mut guard) = self.lock.lock().take() {
            guard.release();
        }
    }

    pub fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    #[pyo3(signature = (_exc_type=None, _exc_val=None, _exc_tb=None))]
    pub fn __exit__(
        &self,
        _exc_type: Option<Py<PyAny>>,
        _exc_val: Option<Py<PyAny>>,
        _exc_tb: Option<Py<PyAny>>,
    ) -> bool {
        self.release();
        false
    }
}

#[pyfunction]
#[pyo3(signature = (header_value=None, now=None))]
pub fn aegis_auth_parse_retry_after(
    py: Python<'_>,
    header_value: Option<String>,
    now: Option<f64>,
) -> PyResult<Option<f64>> {
    py.detach(move || {
        py_safe(move || crate::auth_keeper::parse_retry_after(header_value.as_deref(), now))
    })
}

#[pyfunction]
pub fn aegis_auth_pkce_s256_challenge(py: Python<'_>, verifier: String) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            crate::auth_keeper::pkce_s256_challenge(&verifier)
                .map_err(|err| pyo3::exceptions::PyValueError::new_err(err.message))
        })?
    })
}

#[pyfunction]
pub fn aegis_auth_verify_pkce_s256(
    py: Python<'_>,
    verifier: String,
    expected_challenge: String,
) -> PyResult<bool> {
    py.detach(move || {
        py_safe(move || crate::auth_keeper::verify_pkce_s256(&verifier, &expected_challenge))
    })
}

#[pyfunction]
#[pyo3(signature = (callback_url, expected_state, expected_issuer=None, require_issuer=false))]
pub fn aegis_auth_parse_manual_callback_url(
    py: Python<'_>,
    callback_url: String,
    expected_state: String,
    expected_issuer: Option<String>,
    require_issuer: bool,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let body = match crate::auth_keeper::parse_manual_callback_url(
                &callback_url,
                &expected_state,
                expected_issuer.as_deref(),
                require_issuer,
            ) {
                Ok(code) => serde_json::json!({
                    "ok": true,
                    "authority": "rust_native",
                    "code": code,
                }),
                Err(err) => serde_json::json!({
                    "ok": false,
                    "authority": "rust_native",
                    "code": err.code,
                    "message": err.message,
                    "retry_after_seconds": err.retry_after_seconds,
                }),
            };
            serde_json::to_string(&body).map_err(|e| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {e}"))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (port, remote_host="<remote-host>".to_string()))]
pub fn aegis_auth_build_ssh_port_forward_hint(
    py: Python<'_>,
    port: i64,
    remote_host: String,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            if !(1..=65_535).contains(&port) {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "port must be in [1, 65535]",
                ));
            }
            crate::auth_keeper::build_ssh_port_forward_hint(port as u16, &remote_host)
                .map_err(|err| pyo3::exceptions::PyValueError::new_err(err.message))
        })?
    })
}

#[pyfunction]
pub fn aegis_auth_atomic_write_private_json(
    py: Python<'_>,
    target_path: String,
    payload_json: String,
) -> PyResult<()> {
    py.detach(move || {
        py_safe(move || {
            let val: serde_json::Value = serde_json::from_str(&payload_json).map_err(|e| {
                pyo3::exceptions::PyValueError::new_err(format!("invalid JSON payload: {e}"))
            })?;
            crate::auth_keeper::atomic_write_private_json(std::path::Path::new(&target_path), &val)
                .map_err(|e| pyo3::exceptions::PyOSError::new_err(e.message))
        })?
    })
}

#[pyfunction]
pub fn aegis_auth_quarantine_corrupt_file(
    py: Python<'_>,
    path: String,
) -> PyResult<Option<String>> {
    py.detach(move || {
        py_safe(move || {
            crate::auth_keeper::quarantine_corrupt_file(std::path::Path::new(&path))
                .map(|p| p.to_string_lossy().into_owned())
        })
    })
}

#[pyfunction]
pub fn aegis_auth_read_private_json_or_quarantine(
    py: Python<'_>,
    path: String,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let map =
                crate::auth_keeper::read_private_json_or_quarantine(std::path::Path::new(&path));
            serde_json::to_string(&serde_json::Value::Object(map)).map_err(|e| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {e}"))
            })
        })?
    })
}

#[pyfunction]
pub fn aegis_auth_secret_ref(
    py: Python<'_>,
    provider_kind: String,
    account_id: String,
) -> PyResult<String> {
    py.detach(move || py_safe(move || crate::auth_keeper::secret_ref(&provider_kind, &account_id)))
}

#[pyfunction]
#[pyo3(signature = (expires_at, minted_at=None, now=0.0f64, proactive_lead=900.0f64))]
pub fn aegis_auth_is_token_fresh(
    py: Python<'_>,
    expires_at: f64,
    minted_at: Option<f64>,
    now: f64,
    proactive_lead: f64,
) -> PyResult<bool> {
    py.detach(move || {
        py_safe(move || {
            crate::auth_keeper::is_token_fresh(expires_at, minted_at, now, proactive_lead)
        })
    })
}

#[pyfunction]
#[pyo3(signature = (token_expires_at, token_generation, initial_generation, has_refresh_token, minted_at, cooldown_until, failure_tier, now, proactive_lead, force_refresh))]
pub fn aegis_auth_evaluate_pre_refresh(
    py: Python<'_>,
    token_expires_at: f64,
    token_generation: u64,
    initial_generation: u64,
    has_refresh_token: bool,
    minted_at: Option<f64>,
    cooldown_until: Option<f64>,
    failure_tier: Option<String>,
    now: f64,
    proactive_lead: f64,
    force_refresh: bool,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let decision = crate::auth_keeper::evaluate_pre_refresh_state(
                token_expires_at,
                token_generation,
                initial_generation,
                has_refresh_token,
                minted_at,
                cooldown_until,
                failure_tier.as_deref(),
                now,
                proactive_lead,
                force_refresh,
            );
            serde_json::to_string(&decision).map_err(|e| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {e}"))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (status, retry_after_header, body, now, generic_backoff_s, rotated_backoff_s, current_generation, current_refresh_token))]
pub fn aegis_auth_classify_refresh_response(
    py: Python<'_>,
    status: u16,
    retry_after_header: Option<String>,
    body: Vec<u8>,
    now: f64,
    generic_backoff_s: f64,
    rotated_backoff_s: f64,
    current_generation: u64,
    current_refresh_token: String,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let decision = crate::auth_keeper::classify_refresh_response(
                status,
                retry_after_header.as_deref(),
                &body,
                now,
                generic_backoff_s,
                rotated_backoff_s,
                current_generation,
                &current_refresh_token,
            );
            serde_json::to_string(&decision).map_err(|e| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {e}"))
            })
        })?
    })
}

#[pyfunction]
pub fn aegis_auth_validate_device_auth_prompt(
    py: Python<'_>,
    status: u16,
    body: Vec<u8>,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let body_json = match crate::auth_keeper::validate_device_auth_prompt(status, &body) {
                Ok(prompt) => serde_json::json!({
                    "ok": true,
                    "authority": "rust_native",
                    "prompt": prompt,
                }),
                Err(err) => serde_json::json!({
                    "ok": false,
                    "authority": "rust_native",
                    "code": err.code,
                    "message": err.message,
                    "retry_after_seconds": err.retry_after_seconds,
                }),
            };
            serde_json::to_string(&body_json).map_err(|e| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {e}"))
            })
        })?
    })
}

#[pyfunction]
pub fn aegis_auth_device_flow_poll_step(
    py: Python<'_>,
    status: u16,
    body: Vec<u8>,
    current_interval_s: f64,
    now_mono_s: f64,
    deadline_mono_s: f64,
    is_cancelled: bool,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let decision = crate::auth_keeper::device_flow_poll_step(
                status,
                &body,
                current_interval_s,
                now_mono_s,
                deadline_mono_s,
                is_cancelled,
            );
            serde_json::to_string(&decision).map_err(|e| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {e}"))
            })
        })?
    })
}

#[pyfunction]
pub fn aegis_auth_validate_cli_delegated_sync(
    py: Python<'_>,
    cli_binary: String,
    login_args: Vec<String>,
    token_value: String,
    managed_namespace: String,
    token_generation: i64,
    previous_generation: i64,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let body = match crate::auth_keeper::validate_cli_delegated_sync(
                &cli_binary,
                &login_args,
                &token_value,
                &managed_namespace,
                token_generation,
                previous_generation,
            ) {
                Ok(managed_id) => serde_json::json!({
                    "ok": true,
                    "authority": "rust_native",
                    "managed_id": managed_id,
                }),
                Err(err) => serde_json::json!({
                    "ok": false,
                    "authority": "rust_native",
                    "code": err.code,
                    "message": err.message,
                }),
            };
            serde_json::to_string(&body).map_err(|e| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {e}"))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (ssh_target, remote_dir, artifact_name, token_generation, payload_sha256, strict_host_key_checking="yes".to_string(), identity_file=None))]
pub fn aegis_auth_build_hardened_ssh_projection(
    py: Python<'_>,
    ssh_target: String,
    remote_dir: String,
    artifact_name: String,
    token_generation: i64,
    payload_sha256: String,
    strict_host_key_checking: String,
    identity_file: Option<String>,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let body = match crate::auth_keeper::build_hardened_ssh_projection_command(
                &ssh_target,
                &remote_dir,
                &artifact_name,
                token_generation,
                &payload_sha256,
                &strict_host_key_checking,
                identity_file.as_deref(),
            ) {
                Ok((argv, remote_script)) => serde_json::json!({
                    "ok": true,
                    "authority": "rust_native",
                    "argv": argv,
                    "remote_script": remote_script,
                }),
                Err(err) => serde_json::json!({
                    "ok": false,
                    "authority": "rust_native",
                    "code": err.code,
                    "message": err.message,
                }),
            };
            serde_json::to_string(&body).map_err(|e| {
                pyo3::exceptions::PyRuntimeError::new_err(format!("Serialization failed: {e}"))
            })
        })?
    })
}
