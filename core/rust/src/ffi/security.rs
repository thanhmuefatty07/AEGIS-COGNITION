//! PyO3 bindings for OS-native TOCTOU-safe `scan_read` confinement,
//! parent-owned exclusive `artifact_sealer` promotion, OS isolation live probes,
//! and `syn 2.0` Rust bench linting/mutation.

use super::py_safe;
use crate::resource_platform::{OsIsolationPolicy, probe_os_isolation};
use crate::security::{
    ArtifactPromotionPolicy, DEFAULT_SCAN_READ_MAX_BYTES, ScanReadOptions,
    generate_rust_delta_mutants_ast, lint_rust_bench_source_ast, promote_scratch_artifact,
    scan_read_beneath_with_options,
};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use std::path::PathBuf;

#[pyfunction]
#[pyo3(signature = (root, rel_path, max_bytes=DEFAULT_SCAN_READ_MAX_BYTES, reject_hardlinks=false))]
pub fn aegis_scan_read_beneath<'py>(
    py: Python<'py>,
    root: String,
    rel_path: String,
    max_bytes: usize,
    reject_hardlinks: bool,
) -> PyResult<Bound<'py, PyBytes>> {
    let result = py.detach(move || {
        py_safe(move || {
            let root_path = PathBuf::from(root);
            let rel = PathBuf::from(rel_path);
            let options = ScanReadOptions {
                max_bytes,
                reject_hardlinks,
            };
            scan_read_beneath_with_options(&root_path, &rel, options).map_err(|err| {
                pyo3::exceptions::PyValueError::new_err(format!("scan_read rejected: {err}"))
            })
        })?
    })?;
    Ok(PyBytes::new(py, &result.bytes))
}

#[pyfunction]
#[pyo3(signature = (scratch_root, artifacts_root, rel_path, allowed_rel_paths, max_bytes=DEFAULT_SCAN_READ_MAX_BYTES, reject_hardlinks=true))]
pub fn aegis_seal_promote_artifact_json(
    py: Python<'_>,
    scratch_root: String,
    artifacts_root: String,
    rel_path: String,
    allowed_rel_paths: Vec<String>,
    max_bytes: usize,
    reject_hardlinks: bool,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let policy = ArtifactPromotionPolicy {
                allowed_rel_paths,
                max_bytes,
                reject_hardlinks,
                total_budget_bytes: None,
            };
            let record = promote_scratch_artifact(
                &PathBuf::from(scratch_root),
                &PathBuf::from(artifacts_root),
                &PathBuf::from(rel_path),
                &policy,
            )
            .map_err(|err| {
                pyo3::exceptions::PyValueError::new_err(format!("artifact_sealer rejected: {err}"))
            })?;
            serde_json::to_string(&record).map_err(|err| {
                pyo3::exceptions::PyValueError::new_err(format!(
                    "artifact_sealer serialization error: {err}"
                ))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (scratch_root, target_executable=None, require_os_sandbox=false, allow_network=false))]
pub fn aegis_probe_os_isolation_json(
    py: Python<'_>,
    scratch_root: String,
    target_executable: Option<String>,
    require_os_sandbox: bool,
    allow_network: bool,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let policy = OsIsolationPolicy {
                allow_network,
                scratch_dir: Some(PathBuf::from(&scratch_root)),
                require_os_sandbox,
                ..OsIsolationPolicy::default()
            };
            let target = target_executable.map(PathBuf::from);
            let report =
                probe_os_isolation(&PathBuf::from(&scratch_root), target.as_deref(), &policy);
            serde_json::to_string(&report).map_err(|err| {
                pyo3::exceptions::PyValueError::new_err(format!(
                    "os_isolation serialization error: {err}"
                ))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (source, path="<mem>"))]
pub fn aegis_lint_rust_bench_json(py: Python<'_>, source: String, path: &str) -> PyResult<String> {
    let path_owned = path.to_string();
    py.detach(move || {
        py_safe(move || {
            let findings = lint_rust_bench_source_ast(&source, &path_owned);
            serde_json::to_string(&findings).map_err(|err| {
                pyo3::exceptions::PyValueError::new_err(format!(
                    "bench lint serialization error: {err}"
                ))
            })
        })?
    })
}

#[pyfunction]
#[pyo3(signature = (source, changed_lines, max_mutants=12))]
pub fn aegis_generate_rust_mutants_json(
    py: Python<'_>,
    source: String,
    changed_lines: Vec<usize>,
    max_mutants: usize,
) -> PyResult<String> {
    py.detach(move || {
        py_safe(move || {
            let result = generate_rust_delta_mutants_ast(&source, &changed_lines, max_mutants);
            serde_json::to_string(&result).map_err(|err| {
                pyo3::exceptions::PyValueError::new_err(format!(
                    "rust mutant serialization error: {err}"
                ))
            })
        })?
    })
}
