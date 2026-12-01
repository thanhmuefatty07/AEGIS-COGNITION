//! Security boundary primitives for AEGIS-COGNITION.
//!
//! Provides OS-native TOCTOU-safe file reading (`scan_read`).

pub mod scan_read;

pub use scan_read::{
    DEFAULT_SCAN_READ_MAX_BYTES, MAX_SCAN_READ_CAP_BYTES, ScanReadError, ScanReadOptions,
    ScanReadResult, scan_read_beneath, scan_read_beneath_with_options,
};
