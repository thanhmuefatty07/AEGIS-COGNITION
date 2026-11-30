//! Zero-copy 64B-aligned binary CSR store, generational `DeltaOverlay`, and bi-temporal reflect layer.

pub mod bitemporal;
pub mod format;
pub mod mmap_csr;
pub mod overlay;
