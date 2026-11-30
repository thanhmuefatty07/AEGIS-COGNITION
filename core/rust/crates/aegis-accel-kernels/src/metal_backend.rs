//! Apple Metal 4 compute backend for CSR Personalized PageRank.
//!
//! Compiles and caches the MSL compute library and pipeline state objects once
//! per process on `target_os = "macos"` via the Objective-C ARC bridge in
//! `src/metal_ppr.m`, executing all 20 iterations in a single batched command buffer.

#[cfg(target_os = "macos")]
use std::ffi::CStr;

#[cfg(target_os = "macos")]
const CSR_PPR_MSL_CSTR: &CStr = {
    // Embedded NUL-terminated MSL shader source for runtime compilation & caching.
    const SRC: &str = concat!(include_str!("../shaders/csr_ppr.metal"), "\0");
    match CStr::from_bytes_with_nul(SRC.as_bytes()) {
        Ok(cstr) => cstr,
        Err(_) => panic!("embedded csr_ppr.metal contains interior NUL byte"),
    }
};

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn aegis_metal_is_available(msl_source: *const core::ffi::c_char) -> i32;

    fn aegis_metal_csr_ppr_20iters(
        num_nodes: u32,
        nnz: u32,
        row_offsets: *const u32,
        col_indices: *const u32,
        norm_weights: *const f32,
        dangling_mask: *const u8,
        seed_mass: *const f32,
        alpha: f32,
        out_scores: *mut f32,
        msl_source: *const core::ffi::c_char,
    ) -> i32;
}

/// Returns `true` if a Metal GPU device is available and the `csr_ppr_warp16`
/// compute pipeline compiled successfully.
pub fn is_metal_available() -> bool {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `CSR_PPR_MSL_CSTR` is a static valid NUL-terminated UTF-8 C string.
        unsafe { aegis_metal_is_available(CSR_PPR_MSL_CSTR.as_ptr()) == 1 }
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// Execute 20 iterations of CSR Personalized PageRank on Apple Metal GPU in a
/// single batched command buffer. Returns `Some(())` on success or `None` when
/// running off macOS or if Metal dispatch is unavailable (triggering CPU fallback).
#[allow(clippy::too_many_arguments)]
pub fn try_csr_ppr_20iters(
    num_nodes: usize,
    row_offsets: &[u32],
    col_indices: &[u32],
    norm_weights: &[f32],
    dangling_mask: &[u8],
    seed_mass: &[f32],
    alpha: f32,
    out_scores: &mut [f32],
) -> Option<()> {
    #[cfg(target_os = "macos")]
    {
        let Ok(n_u32) = u32::try_from(num_nodes) else {
            return None;
        };
        let Ok(nnz_u32) = u32::try_from(col_indices.len()) else {
            return None;
        };
        if n_u32 == 0
            || row_offsets.len() != num_nodes + 1
            || norm_weights.len() != col_indices.len()
            || dangling_mask.len() != num_nodes
            || seed_mass.len() != num_nodes
            || out_scores.len() != num_nodes
        {
            return None;
        }
        // SAFETY: All slice bounds and lengths were validated immediately above and
        // `CSR_PPR_MSL_CSTR` is a static valid C string.
        let rc = unsafe {
            aegis_metal_csr_ppr_20iters(
                n_u32,
                nnz_u32,
                row_offsets.as_ptr(),
                col_indices.as_ptr(),
                norm_weights.as_ptr(),
                dangling_mask.as_ptr(),
                seed_mass.as_ptr(),
                alpha,
                out_scores.as_mut_ptr(),
                CSR_PPR_MSL_CSTR.as_ptr(),
            )
        };
        if rc == 0 { Some(()) } else { None }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (
            num_nodes,
            row_offsets,
            col_indices,
            norm_weights,
            dangling_mask,
            seed_mass,
            alpha,
            out_scores,
        );
        None
    }
}
