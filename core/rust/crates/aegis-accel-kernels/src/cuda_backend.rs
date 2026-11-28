//! Optional CUDA warp-per-row compute backend (`cuda` feature gate).
//!
//! When built without `--features cuda` or on hosts without an NVIDIA GPU/driver,
//! `try_csr_ppr_20iters` cleanly returns `None` so callers fall back to CPU SIMD.

#[cfg(feature = "cuda")]
unsafe extern "C" {
    fn aegis_cuda_csr_ppr_20iters(
        num_nodes: u32,
        nnz: u32,
        row_offsets: *const u32,
        col_indices: *const u32,
        norm_weights: *const f32,
        dangling_mask: *const u8,
        seed_mass: *const f32,
        alpha: f32,
        out_scores: *mut f32,
    ) -> i32;
}

/// Returns `true` when compiled with the `cuda` feature flag enabled.
pub const fn is_cuda_compiled() -> bool {
    cfg!(feature = "cuda")
}

/// Execute 20 iterations of CSR Personalized PageRank using the CUDA warp-per-row
/// kernel when compiled with `--features cuda` and an NVIDIA device is present.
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
    #[cfg(feature = "cuda")]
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
        // SAFETY: All slice bounds and lengths were validated immediately above.
        let rc = unsafe {
            aegis_cuda_csr_ppr_20iters(
                n_u32,
                nnz_u32,
                row_offsets.as_ptr(),
                col_indices.as_ptr(),
                norm_weights.as_ptr(),
                dangling_mask.as_ptr(),
                seed_mass.as_ptr(),
                alpha,
                out_scores.as_mut_ptr(),
            )
        };
        if rc == 0 { Some(()) } else { None }
    }
    #[cfg(not(feature = "cuda"))]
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
