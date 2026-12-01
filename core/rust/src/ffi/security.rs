//! PyO3 bindings for OS-native TOCTOU-safe `scan_read` confinement.

use super::py_safe;
use crate::security::{
    DEFAULT_SCAN_READ_MAX_BYTES, ScanReadOptions, scan_read_beneath_with_options,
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
