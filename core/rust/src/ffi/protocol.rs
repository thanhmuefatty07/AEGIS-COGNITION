//! PyO3 FFI bindings for `crate::protocol` (ACP v1/v2, UTCP v1.0.1, Dual-Mode Policy, Cache Prefix).

use super::py_safe;
use pyo3::prelude::*;

#[pyfunction]
#[pyo3(signature = (frame_json, current_state=None, expected_direction=None))]
pub fn aegis_validate_acp_frame(
    frame_json: String,
    current_state: Option<String>,
    expected_direction: Option<String>,
) -> PyResult<String> {
    py_safe(move || {
        let phase = match current_state.as_deref() {
            Some(raw) if !raw.trim().is_empty() => crate::protocol::AcpSessionPhase::parse(raw)
                .map_err(|err| pyo3::exceptions::PyValueError::new_err(err.to_string()))?,
            _ => crate::protocol::AcpSessionPhase::Active,
        };
        let direction = match expected_direction.as_deref() {
            Some(raw) if !raw.trim().is_empty() => Some(
                crate::protocol::AcpDirection::parse(raw)
                    .map_err(|err| pyo3::exceptions::PyValueError::new_err(err.to_string()))?,
            ),
            _ => None,
        };
        let validated =
            crate::protocol::parse_and_validate_acp_frame(&frame_json, phase, direction)
                .map_err(|err| pyo3::exceptions::PyValueError::new_err(err.to_string()))?;
        serde_json::to_string(&validated)
            .map_err(|err| pyo3::exceptions::PyRuntimeError::new_err(err.to_string()))
    })?
}

#[pyfunction]
pub fn aegis_validate_utcp_manual(manual_json: String) -> PyResult<String> {
    py_safe(move || {
        let index = crate::protocol::parse_and_validate_utcp_manual(&manual_json)
            .map_err(|err| pyo3::exceptions::PyValueError::new_err(err.to_string()))?;
        serde_json::to_string(&serde_json::json!({
            "utcp_version": index.utcp_version,
            "tool_count": index.len(),
            "tools": index.descriptors,
        }))
        .map_err(|err| pyo3::exceptions::PyRuntimeError::new_err(err.to_string()))
    })?
}

#[pyfunction]
pub fn aegis_check_dual_mode_policy(policy_request_json: String) -> PyResult<String> {
    py_safe(move || {
        let req: crate::protocol::DualModePolicyRequest =
            serde_json::from_str(&policy_request_json).map_err(|err| {
                pyo3::exceptions::PyValueError::new_err(format!(
                    "invalid dual-mode policy request JSON: {err}"
                ))
            })?;
        let decision = crate::protocol::check_dual_mode_policy(&req);
        serde_json::to_string(&decision)
            .map_err(|err| pyo3::exceptions::PyRuntimeError::new_err(err.to_string()))
    })?
}

#[pyfunction]
pub fn aegis_plan_cache_prefix(plan_request_json: String) -> PyResult<String> {
    py_safe(move || {
        let req: crate::protocol::CachePrefixRequest = serde_json::from_str(&plan_request_json)
            .map_err(|err| {
                pyo3::exceptions::PyValueError::new_err(format!(
                    "invalid cache prefix request JSON: {err}"
                ))
            })?;
        let plan = crate::protocol::plan_cache_prefix(&req)
            .map_err(|err| pyo3::exceptions::PyValueError::new_err(err.to_string()))?;
        serde_json::to_string(&plan)
            .map_err(|err| pyo3::exceptions::PyRuntimeError::new_err(err.to_string()))
    })?
}
