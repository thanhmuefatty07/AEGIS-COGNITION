//! Sparse CSR Personalized PageRank (20 iterations) across CPU SIMD (`aarch64` NEON
//! `vfmaq_f32`, `x86_64` AVX2+FMA, scalar oracle), Apple Metal 4 16-lane warp-per-row
//! GPU dispatch (`N >= 5,000` on macOS), and optional CUDA parity kernel.

use crate::{cuda_backend, metal_backend};
use rayon::prelude::*;

/// Node count crossover calibrated from Apple M1 Pro CSR PageRank benchmarks
/// (`mac_silicon_bench.md`: Metal surpasses 8T NEON above ~5k nodes / ~80k edges).
pub const METAL_CSR_PPR_MIN_NODES: usize = 5_000;
/// Edge count crossover triggering Metal GPU dispatch when enabled on macOS.
pub const METAL_CSR_PPR_MIN_NNZ: usize = 80_000;
/// Fixed iteration count matching hypergraph PPR ranking semantics.
pub const PPR_DEFAULT_ITERATIONS: usize = 20;

/// Selected execution backend for CSR Personalized PageRank.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CsrPprBackend {
    MetalGpu,
    CudaGpu,
    CpuNeonFma,
    CpuAvx2Fma,
    CpuScalar,
}

impl CsrPprBackend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MetalGpu => "apple-metal-warp16",
            Self::CudaGpu => "cuda-warp16",
            Self::CpuNeonFma => "aarch64-neon-fma",
            Self::CpuAvx2Fma => "x86_64-avx2-fma",
            Self::CpuScalar => "cpu-scalar",
        }
    }
}

/// Reusable scratch buffers allowing zero-allocation repeated `csr_ppr_20iters_into` calls.
#[derive(Clone, Debug, Default)]
pub struct CsrPprScratch {
    next_rank: Vec<f32>,
}

impl CsrPprScratch {
    pub fn with_nodes(num_nodes: usize) -> Self {
        Self {
            next_rank: vec![0.0; num_nodes],
        }
    }
}

/// Normalized pull-form Compressed Sparse Row (CSR) transition graph.
///
/// Row `v` stores all incoming neighbor nodes `u` along with normalized transition
/// weights `w(u -> v) / out_sum[u]` so each row reduction (`rank_next[v]`) proceeds
/// without atomics across CPU cores or 16-lane GPU sub-warps.
#[derive(Clone, Debug)]
pub struct CsrGraph {
    num_nodes: usize,
    row_offsets: Vec<u32>,
    col_indices: Vec<u32>,
    norm_weights: Vec<f32>,
    dangling_mask: Vec<u8>,
    dangling_nodes: Vec<u32>,
}

impl CsrGraph {
    /// Build a pull-form normalized CSR graph from directed edges `(src, dst, weight)`.
    pub fn from_directed_edges(
        num_nodes: usize,
        edges: &[(usize, usize, f32)],
    ) -> Result<Self, &'static str> {
        if num_nodes == 0 {
            return Err("CSR graph requires at least 1 node");
        }
        if num_nodes > i32::MAX as usize {
            return Err("CSR graph node count exceeds i32::MAX");
        }
        let mut out_sum = vec![0.0f64; num_nodes];
        for &(src, dst, weight) in edges {
            if src >= num_nodes || dst >= num_nodes {
                return Err("edge endpoint out of node range");
            }
            if !weight.is_finite() || weight < 0.0 {
                return Err("edge weights must be finite and non-negative");
            }
            if weight > 0.0 {
                out_sum[src] += weight as f64;
            }
        }

        // 2-pass flat counting sort replaces `N` per-node heap `Vec` allocations.
        let mut in_counts = vec![0usize; num_nodes];
        let mut total_nnz = 0usize;
        for &(src, dst, weight) in edges {
            if weight > 0.0 && out_sum[src] > 0.0 {
                in_counts[dst] += 1;
                total_nnz += 1;
            }
        }

        let mut dangling_mask = Vec::with_capacity(num_nodes);
        let mut dangling_nodes = Vec::new();
        for (u, &s) in out_sum.iter().enumerate() {
            if s <= 0.0 {
                dangling_mask.push(1u8);
                dangling_nodes.push(u as u32);
            } else {
                dangling_mask.push(0u8);
            }
        }

        let mut row_offsets = Vec::with_capacity(num_nodes + 1);
        let mut write_pos = Vec::with_capacity(num_nodes);
        let mut running = 0usize;
        for &c in &in_counts {
            row_offsets.push(u32::try_from(running).map_err(|_| "CSR nnz overflow")?);
            write_pos.push(running);
            running += c;
        }
        row_offsets.push(u32::try_from(running).map_err(|_| "CSR nnz overflow")?);

        let mut pairs = vec![(0u32, 0.0f32); total_nnz];
        for &(src, dst, weight) in edges {
            if weight <= 0.0 || out_sum[src] <= 0.0 {
                continue;
            }
            let norm = ((weight as f64) / out_sum[src]) as f32;
            let pos = write_pos[dst];
            write_pos[dst] += 1;
            pairs[pos] = (src as u32, norm);
        }

        let mut col_indices = Vec::with_capacity(total_nnz);
        let mut norm_weights = Vec::with_capacity(total_nnz);
        for v in 0..num_nodes {
            let start = row_offsets[v] as usize;
            let end = row_offsets[v + 1] as usize;
            let row = &mut pairs[start..end];
            if row.len() > 1 {
                row.sort_unstable_by_key(|&(u, _)| u);
            }
            for &(u, nw) in row.iter() {
                col_indices.push(u);
                norm_weights.push(nw);
            }
        }

        Ok(Self {
            num_nodes,
            row_offsets,
            col_indices,
            norm_weights,
            dangling_mask,
            dangling_nodes,
        })
    }

    pub fn num_nodes(&self) -> usize {
        self.num_nodes
    }

    pub fn nnz(&self) -> usize {
        self.col_indices.len()
    }

    pub fn row_offsets(&self) -> &[u32] {
        &self.row_offsets
    }

    pub fn col_indices(&self) -> &[u32] {
        &self.col_indices
    }

    pub fn norm_weights(&self) -> &[f32] {
        &self.norm_weights
    }

    pub fn dangling_mask(&self) -> &[u8] {
        &self.dangling_mask
    }

    /// Run 20 iterations of CSR Personalized PageRank using auto-selected GPU/SIMD dispatch.
    pub fn csr_ppr_20iters(
        &self,
        seed_mass: &[f32],
        alpha: f32,
    ) -> Result<(Vec<f32>, CsrPprBackend), &'static str> {
        let mut out_scores = vec![0.0f32; self.num_nodes];
        let mut scratch = CsrPprScratch::with_nodes(self.num_nodes);
        let backend = self.csr_ppr_20iters_into(seed_mass, alpha, &mut out_scores, &mut scratch)?;
        Ok((out_scores, backend))
    }

    /// Run 20 iterations of CSR Personalized PageRank into pre-allocated buffers.
    pub fn csr_ppr_20iters_into(
        &self,
        seed_mass: &[f32],
        alpha: f32,
        out_scores: &mut [f32],
        scratch: &mut CsrPprScratch,
    ) -> Result<CsrPprBackend, &'static str> {
        self.validate_inputs(seed_mass, alpha, out_scores)?;
        if (self.num_nodes >= METAL_CSR_PPR_MIN_NODES || self.nnz() >= METAL_CSR_PPR_MIN_NNZ)
            && metal_backend::try_csr_ppr_20iters(
                self.num_nodes,
                &self.row_offsets,
                &self.col_indices,
                &self.norm_weights,
                &self.dangling_mask,
                seed_mass,
                alpha,
                out_scores,
            )
            .is_some()
        {
            return Ok(CsrPprBackend::MetalGpu);
        }

        if (self.num_nodes >= METAL_CSR_PPR_MIN_NODES || self.nnz() >= METAL_CSR_PPR_MIN_NNZ)
            && cuda_backend::try_csr_ppr_20iters(
                self.num_nodes,
                &self.row_offsets,
                &self.col_indices,
                &self.norm_weights,
                &self.dangling_mask,
                seed_mass,
                alpha,
                out_scores,
            )
            .is_some()
        {
            return Ok(CsrPprBackend::CudaGpu);
        }

        self.csr_ppr_20iters_cpu_into(seed_mass, alpha, out_scores, scratch)
    }

    /// Run 20 iterations of CSR Personalized PageRank on the highest CPU SIMD tier available.
    pub fn csr_ppr_20iters_cpu_into(
        &self,
        seed_mass: &[f32],
        alpha: f32,
        out_scores: &mut [f32],
        scratch: &mut CsrPprScratch,
    ) -> Result<CsrPprBackend, &'static str> {
        self.validate_inputs(seed_mass, alpha, out_scores)?;
        if scratch.next_rank.len() != self.num_nodes {
            scratch.next_rank.resize(self.num_nodes, 0.0);
        }
        out_scores.copy_from_slice(seed_mass);

        #[cfg(target_arch = "aarch64")]
        {
            // SAFETY: AArch64 baseline guarantees NEON; `validate_inputs` verified slice lengths.
            unsafe {
                run_ppr_20iters_neon_fma(
                    self.num_nodes,
                    &self.row_offsets,
                    &self.col_indices,
                    &self.norm_weights,
                    &self.dangling_nodes,
                    seed_mass,
                    alpha,
                    out_scores,
                    &mut scratch.next_rank,
                );
            }
            Ok(CsrPprBackend::CpuNeonFma)
        }
        #[cfg(target_arch = "x86_64")]
        {
            if std::is_x86_feature_detected!("avx2") && std::is_x86_feature_detected!("fma") {
                // SAFETY: Runtime probe verified AVX2 + FMA once outside all 20 iterations.
                unsafe {
                    run_ppr_20iters_avx2_fma(
                        self.num_nodes,
                        &self.row_offsets,
                        &self.col_indices,
                        &self.norm_weights,
                        &self.dangling_nodes,
                        seed_mass,
                        alpha,
                        out_scores,
                        &mut scratch.next_rank,
                    );
                }
                return Ok(CsrPprBackend::CpuAvx2Fma);
            }
            run_ppr_20iters_scalar(
                self.num_nodes,
                &self.row_offsets,
                &self.col_indices,
                &self.norm_weights,
                &self.dangling_nodes,
                seed_mass,
                alpha,
                out_scores,
                &mut scratch.next_rank,
            );
            Ok(CsrPprBackend::CpuScalar)
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        {
            run_ppr_20iters_scalar(
                self.num_nodes,
                &self.row_offsets,
                &self.col_indices,
                &self.norm_weights,
                &self.dangling_nodes,
                seed_mass,
                alpha,
                out_scores,
                &mut scratch.next_rank,
            );
            Ok(CsrPprBackend::CpuScalar)
        }
    }

    /// Single-threaded scalar reference oracle for CSR Personalized PageRank (20 iterations).
    pub fn csr_ppr_20iters_scalar_oracle(
        &self,
        seed_mass: &[f32],
        alpha: f32,
        out_scores: &mut [f32],
        scratch: &mut CsrPprScratch,
    ) -> Result<(), &'static str> {
        self.validate_inputs(seed_mass, alpha, out_scores)?;
        if scratch.next_rank.len() != self.num_nodes {
            scratch.next_rank.resize(self.num_nodes, 0.0);
        }
        out_scores.copy_from_slice(seed_mass);

        for _ in 0..PPR_DEFAULT_ITERATIONS {
            let mut dangling_mass = 0.0f32;
            for (&r, &is_d) in out_scores.iter().zip(self.dangling_mask.iter()) {
                if is_d != 0 {
                    dangling_mass += r;
                }
            }
            let teleport = (1.0 - alpha) + alpha * dangling_mass;
            for (v, dst) in scratch.next_rank.iter_mut().enumerate() {
                let start = self.row_offsets[v] as usize;
                let end = self.row_offsets[v + 1] as usize;
                let accum = spmv_row_scalar(
                    out_scores,
                    &self.col_indices[start..end],
                    &self.norm_weights[start..end],
                );
                *dst = alpha * accum + teleport * seed_mass[v];
            }
            out_scores.copy_from_slice(&scratch.next_rank);
        }
        Ok(())
    }

    #[inline]
    fn validate_inputs(
        &self,
        seed_mass: &[f32],
        alpha: f32,
        out_scores: &[f32],
    ) -> Result<(), &'static str> {
        if seed_mass.len() != self.num_nodes || out_scores.len() != self.num_nodes {
            return invalid_input_err("seed_mass and out_scores must match num_nodes");
        }
        if !alpha.is_finite() || !(0.0..1.0).contains(&alpha) {
            return invalid_input_err("alpha damping factor must be finite and in [0.0, 1.0)");
        }
        Ok(())
    }
}

#[cold]
#[inline(never)]
fn invalid_input_err(msg: &'static str) -> Result<(), &'static str> {
    Err(msg)
}

/// Validate raw CSR buffers before passing pointers to unsafe GPU (Metal / CUDA) FFI shims.
#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_gpu_csr_buffers(
    num_nodes: usize,
    row_offsets: &[u32],
    col_indices: &[u32],
    norm_weights: &[f32],
    dangling_mask: &[u8],
    seed_mass: &[f32],
    alpha: f32,
    out_scores: &[f32],
) -> Option<(u32, u32)> {
    let n_u32 = u32::try_from(num_nodes).ok()?;
    if n_u32 == 0 || n_u32 == u32::MAX {
        return None;
    }
    let nnz_u32 = u32::try_from(col_indices.len()).ok()?;
    let expected_offsets = num_nodes.checked_add(1)?;
    if row_offsets.len() != expected_offsets
        || norm_weights.len() != col_indices.len()
        || dangling_mask.len() != num_nodes
        || seed_mass.len() != num_nodes
        || out_scores.len() != num_nodes
        || !alpha.is_finite()
        || !(0.0..1.0).contains(&alpha)
    {
        return None;
    }
    let mut prev = 0u32;
    for &off in row_offsets {
        if off < prev || off > nnz_u32 {
            return None;
        }
        prev = off;
    }
    if row_offsets.last().copied() != Some(nnz_u32) {
        return None;
    }
    if col_indices.iter().any(|&c| c >= n_u32) {
        return None;
    }
    Some((n_u32, nnz_u32))
}

#[inline]
fn dangling_mass_sparse(rank: &[f32], dangling_nodes: &[u32]) -> f32 {
    let mut sum = 0.0f32;
    for &u in dangling_nodes {
        sum = sum.algebraic_add(rank[u as usize]);
    }
    sum
}

#[allow(clippy::too_many_arguments)]
#[cfg_attr(target_arch = "aarch64", allow(dead_code))]
fn run_ppr_20iters_scalar(
    n: usize,
    row_offsets: &[u32],
    col_indices: &[u32],
    norm_weights: &[f32],
    dangling_nodes: &[u32],
    seed_mass: &[f32],
    alpha: f32,
    out_scores: &mut [f32],
    next_buf: &mut [f32],
) {
    assert_eq!(row_offsets.len(), n + 1);
    assert_eq!(col_indices.len(), norm_weights.len());
    let (mut cur, mut nxt): (&mut [f32], &mut [f32]) = (out_scores, next_buf);
    for _ in 0..PPR_DEFAULT_ITERATIONS {
        let dangling_mass = dangling_mass_sparse(cur, dangling_nodes);
        let teleport = (1.0 - alpha) + alpha * dangling_mass;
        let rank: &[f32] = cur;
        let update_row = |(v, dst): (usize, &mut f32)| {
            let start = row_offsets[v] as usize;
            let end = row_offsets[v + 1] as usize;
            let accum = spmv_row_scalar(rank, &col_indices[start..end], &norm_weights[start..end]);
            *dst = alpha
                .algebraic_mul(accum)
                .algebraic_add(teleport.algebraic_mul(seed_mass[v]));
        };
        if n >= 2048 {
            nxt.par_iter_mut().enumerate().for_each(update_row);
        } else {
            nxt.iter_mut().enumerate().for_each(update_row);
        }
        std::mem::swap(&mut cur, &mut nxt);
    }
    // `PPR_DEFAULT_ITERATIONS == 20` is even, so `cur` already aliases `out_scores`.
    const {
        assert!(PPR_DEFAULT_ITERATIONS.is_multiple_of(2));
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[allow(clippy::too_many_arguments)]
unsafe fn run_ppr_20iters_neon_fma(
    n: usize,
    row_offsets: &[u32],
    col_indices: &[u32],
    norm_weights: &[f32],
    dangling_nodes: &[u32],
    seed_mass: &[f32],
    alpha: f32,
    out_scores: &mut [f32],
    next_buf: &mut [f32],
) {
    assert_eq!(row_offsets.len(), n + 1);
    assert_eq!(col_indices.len(), norm_weights.len());
    let (mut cur, mut nxt): (&mut [f32], &mut [f32]) = (out_scores, next_buf);
    for _ in 0..PPR_DEFAULT_ITERATIONS {
        let dangling_mass = dangling_mass_sparse(cur, dangling_nodes);
        let teleport = (1.0 - alpha) + alpha * dangling_mass;
        let rank: &[f32] = cur;
        if n >= 2048 {
            nxt.par_chunks_mut(256)
                .enumerate()
                .for_each(|(chunk_idx, chunk)| {
                    // SAFETY: NEON mandatory on aarch64; slice lengths verified by caller.
                    unsafe {
                        run_ppr_chunk_neon_fma(
                            chunk_idx * 256,
                            chunk,
                            rank,
                            row_offsets,
                            col_indices,
                            norm_weights,
                            seed_mass,
                            alpha,
                            teleport,
                        );
                    }
                });
        } else {
            // SAFETY: NEON mandatory on aarch64.
            unsafe {
                run_ppr_chunk_neon_fma(
                    0,
                    nxt,
                    rank,
                    row_offsets,
                    col_indices,
                    norm_weights,
                    seed_mass,
                    alpha,
                    teleport,
                );
            }
        }
        std::mem::swap(&mut cur, &mut nxt);
    }
    const {
        assert!(PPR_DEFAULT_ITERATIONS.is_multiple_of(2));
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[allow(clippy::too_many_arguments)]
unsafe fn run_ppr_chunk_neon_fma(
    base_v: usize,
    chunk: &mut [f32],
    rank: &[f32],
    row_offsets: &[u32],
    col_indices: &[u32],
    norm_weights: &[f32],
    seed_mass: &[f32],
    alpha: f32,
    teleport: f32,
) {
    for (local_i, dst) in chunk.iter_mut().enumerate() {
        let v = base_v + local_i;
        let start = row_offsets[v] as usize;
        let end = row_offsets[v + 1] as usize;
        // SAFETY: NEON enabled by function target_feature attribute.
        let accum =
            unsafe { spmv_row_neon_fma(rank, &col_indices[start..end], &norm_weights[start..end]) };
        *dst = alpha.mul_add(accum, teleport * seed_mass[v]);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma")]
#[allow(clippy::too_many_arguments)]
unsafe fn run_ppr_20iters_avx2_fma(
    n: usize,
    row_offsets: &[u32],
    col_indices: &[u32],
    norm_weights: &[f32],
    dangling_nodes: &[u32],
    seed_mass: &[f32],
    alpha: f32,
    out_scores: &mut [f32],
    next_buf: &mut [f32],
) {
    assert_eq!(row_offsets.len(), n + 1);
    assert_eq!(col_indices.len(), norm_weights.len());
    let (mut cur, mut nxt): (&mut [f32], &mut [f32]) = (out_scores, next_buf);
    for _ in 0..PPR_DEFAULT_ITERATIONS {
        let dangling_mass = dangling_mass_sparse(cur, dangling_nodes);
        let teleport = (1.0 - alpha) + alpha * dangling_mass;
        let rank: &[f32] = cur;
        if n >= 2048 {
            nxt.par_chunks_mut(256)
                .enumerate()
                .for_each(|(chunk_idx, chunk)| {
                    // SAFETY: AVX2+FMA verified once by caller before loop entry.
                    unsafe {
                        run_ppr_chunk_avx2_fma(
                            chunk_idx * 256,
                            chunk,
                            rank,
                            row_offsets,
                            col_indices,
                            norm_weights,
                            seed_mass,
                            alpha,
                            teleport,
                        );
                    }
                });
        } else {
            // SAFETY: AVX2+FMA verified once by caller before loop entry.
            unsafe {
                run_ppr_chunk_avx2_fma(
                    0,
                    nxt,
                    rank,
                    row_offsets,
                    col_indices,
                    norm_weights,
                    seed_mass,
                    alpha,
                    teleport,
                );
            }
        }
        std::mem::swap(&mut cur, &mut nxt);
    }
    const {
        assert!(PPR_DEFAULT_ITERATIONS.is_multiple_of(2));
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma")]
#[allow(clippy::too_many_arguments)]
unsafe fn run_ppr_chunk_avx2_fma(
    base_v: usize,
    chunk: &mut [f32],
    rank: &[f32],
    row_offsets: &[u32],
    col_indices: &[u32],
    norm_weights: &[f32],
    seed_mass: &[f32],
    alpha: f32,
    teleport: f32,
) {
    for (local_i, dst) in chunk.iter_mut().enumerate() {
        let v = base_v + local_i;
        let start = row_offsets[v] as usize;
        let end = row_offsets[v + 1] as usize;
        // SAFETY: AVX2+FMA enabled by function target_feature attribute.
        let accum =
            unsafe { spmv_row_avx2_fma(rank, &col_indices[start..end], &norm_weights[start..end]) };
        *dst = alpha.mul_add(accum, teleport * seed_mass[v]);
    }
}

#[inline]
fn spmv_row_scalar(rank: &[f32], cols: &[u32], weights: &[f32]) -> f32 {
    let mut accum = 0.0f32;
    for (&c, &w) in cols.iter().zip(weights.iter()) {
        // SAFETY/INVARIANT: constructor validated `c < num_nodes == rank.len()`.
        accum = accum.algebraic_add(rank[c as usize].algebraic_mul(w));
    }
    accum
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn spmv_row_neon_fma(rank: &[f32], cols: &[u32], weights: &[f32]) -> f32 {
    use core::arch::aarch64::{vaddq_f32, vaddvq_f32, vdupq_n_f32, vfmaq_f32, vld1q_f32};
    let len = cols.len();
    let mut acc0 = vdupq_n_f32(0.0);
    let mut acc1 = vdupq_n_f32(0.0);
    let mut i = 0usize;
    while i + 8 <= len {
        let g0 = [
            rank[cols[i] as usize],
            rank[cols[i + 1] as usize],
            rank[cols[i + 2] as usize],
            rank[cols[i + 3] as usize],
        ];
        let g1 = [
            rank[cols[i + 4] as usize],
            rank[cols[i + 5] as usize],
            rank[cols[i + 6] as usize],
            rank[cols[i + 7] as usize],
        ];
        // SAFETY: `i + 8 <= len == weights.len()`.
        let (vr0, vw0, vr1, vw1) = unsafe {
            (
                vld1q_f32(g0.as_ptr()),
                vld1q_f32(weights.as_ptr().add(i)),
                vld1q_f32(g1.as_ptr()),
                vld1q_f32(weights.as_ptr().add(i + 4)),
            )
        };
        acc0 = vfmaq_f32(acc0, vr0, vw0);
        acc1 = vfmaq_f32(acc1, vr1, vw1);
        i += 8;
    }
    while i + 4 <= len {
        let gathered = [
            rank[cols[i] as usize],
            rank[cols[i + 1] as usize],
            rank[cols[i + 2] as usize],
            rank[cols[i + 3] as usize],
        ];
        // SAFETY: `gathered` is 4 f32s and `i + 4 <= len == weights.len()`.
        let (vr, vw) = unsafe {
            (
                vld1q_f32(gathered.as_ptr()),
                vld1q_f32(weights.as_ptr().add(i)),
            )
        };
        acc0 = vfmaq_f32(acc0, vr, vw);
        i += 4;
    }
    let mut total = vaddvq_f32(vaddq_f32(acc0, acc1));
    while i < len {
        total = rank[cols[i] as usize].mul_add(weights[i], total);
        i += 1;
    }
    total
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma")]
#[inline]
unsafe fn hsum256_ps(v: core::arch::x86_64::__m256) -> f32 {
    use core::arch::x86_64::{
        _mm_add_ps, _mm_add_ss, _mm_cvtss_f32, _mm_movehl_ps, _mm_shuffle_ps,
        _mm256_castps256_ps128, _mm256_extractf128_ps,
    };
    let lo = _mm256_castps256_ps128(v);
    let hi = _mm256_extractf128_ps::<1>(v);
    let s128 = _mm_add_ps(lo, hi);
    let s64 = _mm_add_ps(s128, _mm_movehl_ps(s128, s128));
    let s32 = _mm_add_ss(s64, _mm_shuffle_ps::<0x55>(s64, s64));
    _mm_cvtss_f32(s32)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma")]
#[inline]
unsafe fn spmv_row_avx2_fma(rank: &[f32], cols: &[u32], weights: &[f32]) -> f32 {
    use core::arch::x86_64::{
        _mm256_add_ps, _mm256_fmadd_ps, _mm256_i32gather_ps, _mm256_loadu_ps, _mm256_loadu_si256,
        _mm256_setzero_ps,
    };
    let len = cols.len();
    let mut acc0 = _mm256_setzero_ps();
    let mut acc1 = _mm256_setzero_ps();
    let mut i = 0usize;
    let cp = cols.as_ptr();
    let wp = weights.as_ptr();
    let rp = rank.as_ptr();
    while i + 16 <= len {
        // SAFETY: `i + 16 <= len`, `cols[i..i+16]` are all strictly `< rank.len() < i32::MAX`.
        unsafe {
            let idx0 = _mm256_loadu_si256(cp.add(i) as *const _);
            let r0 = _mm256_i32gather_ps::<4>(rp, idx0);
            let w0 = _mm256_loadu_ps(wp.add(i));
            acc0 = _mm256_fmadd_ps(r0, w0, acc0);

            let idx1 = _mm256_loadu_si256(cp.add(i + 8) as *const _);
            let r1 = _mm256_i32gather_ps::<4>(rp, idx1);
            let w1 = _mm256_loadu_ps(wp.add(i + 8));
            acc1 = _mm256_fmadd_ps(r1, w1, acc1);
        }
        i += 16;
    }
    while i + 8 <= len {
        // SAFETY: `i + 8 <= len`, `cols[i..i+8]` are all strictly `< rank.len() < i32::MAX`.
        unsafe {
            let idx = _mm256_loadu_si256(cp.add(i) as *const _);
            let r_gathered = _mm256_i32gather_ps::<4>(rp, idx);
            let w_vec = _mm256_loadu_ps(wp.add(i));
            acc0 = _mm256_fmadd_ps(r_gathered, w_vec, acc0);
        }
        i += 8;
    }
    // SAFETY: AVX2+FMA enabled by function target_feature attribute.
    let mut total = unsafe { hsum256_ps(_mm256_add_ps(acc0, acc1)) };
    while i < len {
        total = rank[cols[i] as usize].mul_add(weights[i], total);
        i += 1;
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    fn forward_push_reference_oracle(
        num_nodes: usize,
        edges: &[(usize, usize, f32)],
        seed_mass: &[f32],
        alpha: f32,
    ) -> Vec<f32> {
        let mut out_edges: Vec<Vec<(usize, f64)>> = vec![Vec::new(); num_nodes];
        let mut out_sum = vec![0.0f64; num_nodes];
        for &(u, v, w) in edges {
            if w > 0.0 {
                out_edges[u].push((v, w as f64));
                out_sum[u] += w as f64;
            }
        }
        let mut rank: Vec<f64> = seed_mass.iter().map(|&s| s as f64).collect();
        let mut next = vec![0.0f64; num_nodes];
        for _ in 0..PPR_DEFAULT_ITERATIONS {
            let mut dangling_mass = 0.0f64;
            for u in 0..num_nodes {
                if out_sum[u] <= 0.0 {
                    dangling_mass += rank[u];
                }
            }
            let teleport = (1.0 - alpha as f64) + (alpha as f64) * dangling_mass;
            for i in 0..num_nodes {
                next[i] = teleport * (seed_mass[i] as f64);
            }
            for u in 0..num_nodes {
                if out_sum[u] <= 0.0 || rank[u] <= 0.0 {
                    continue;
                }
                let scale = (alpha as f64) * rank[u] / out_sum[u];
                for &(v, w) in &out_edges[u] {
                    next[v] += scale * w;
                }
            }
            std::mem::swap(&mut rank, &mut next);
        }
        rank.into_iter().map(|x| x as f32).collect()
    }

    #[test]
    fn csr_ppr_20iters_matches_forward_oracle_and_simd_within_1e6() {
        // Bound large parallel graph size under Miri ONLY so Miri completes rapidly.
        #[cfg(miri)]
        let sizes: &[usize] = &[24usize, 48];
        #[cfg(not(miri))]
        let sizes: &[usize] = &[64usize, 512, 5_100];

        // Test across small & medium graphs with dangling sink nodes & high-degree hubs
        for &n in sizes {
            let mut edges = Vec::new();
            for u in 0..n {
                // Leave every 11th node as a dangling sink node to exercise dangling redistribution
                if u % 11 == 0 {
                    continue;
                }
                let deg = if u % 7 == 0 { 19 } else { 4 };
                for step in 1..=deg {
                    let v = (u * 37 + step * 13 + 5) % n;
                    let w = 0.25 + ((u + step) % 5) as f32 * 0.2;
                    edges.push((u, v, w));
                }
            }
            let mut seed = vec![0.0f32; n];
            seed[1] = 0.6;
            seed[n / 2] = 0.3;
            seed[n - 1] = 0.1;

            let graph = CsrGraph::from_directed_edges(n, &edges).expect("csr");
            let mut scalar_out = vec![0.0f32; n];
            let mut scratch = CsrPprScratch::with_nodes(n);
            graph
                .csr_ppr_20iters_scalar_oracle(&seed, 0.85, &mut scalar_out, &mut scratch)
                .expect("scalar oracle");

            let (dispatch_out, _backend) = graph.csr_ppr_20iters(&seed, 0.85).expect("dispatch");
            let push_oracle = forward_push_reference_oracle(n, &edges, &seed, 0.85);

            let max_diff_dispatch = scalar_out
                .iter()
                .zip(dispatch_out.iter())
                .map(|(a, b)| (a - b).abs())
                .fold(0.0f32, f32::max);
            assert!(
                max_diff_dispatch <= 1e-6,
                "dispatch diverged from scalar at n={n}: max_abs_diff={max_diff_dispatch}"
            );

            let max_diff_push = push_oracle
                .iter()
                .zip(dispatch_out.iter())
                .map(|(a, b)| (a - b).abs())
                .fold(0.0f32, f32::max);
            assert!(
                max_diff_push <= 1e-6,
                "CSR pull diverged from forward-push oracle at n={n}: max_abs_diff={max_diff_push}"
            );

            // Probability conservation sanity check
            let sum_mass: f32 = dispatch_out.iter().sum();
            assert!(
                (sum_mass - 1.0).abs() <= 1e-4,
                "probability sum drifted: {sum_mass}"
            );
        }
    }

    #[test]
    fn csr_graph_validation_getters_scratch_resize_and_degree_boundaries() {
        assert_eq!(CsrPprBackend::MetalGpu.as_str(), "apple-metal-warp16");
        assert_eq!(CsrPprBackend::CudaGpu.as_str(), "cuda-warp16");
        assert_eq!(CsrPprBackend::CpuNeonFma.as_str(), "aarch64-neon-fma");
        assert_eq!(CsrPprBackend::CpuAvx2Fma.as_str(), "x86_64-avx2-fma");
        assert_eq!(CsrPprBackend::CpuScalar.as_str(), "cpu-scalar");

        // Constructor error paths
        assert!(CsrGraph::from_directed_edges(0, &[]).is_err());
        assert!(CsrGraph::from_directed_edges(3, &[(3, 0, 1.0)]).is_err());
        assert!(CsrGraph::from_directed_edges(3, &[(0, 3, 1.0)]).is_err());
        assert!(CsrGraph::from_directed_edges(3, &[(0, 1, -0.5)]).is_err());
        assert!(CsrGraph::from_directed_edges(3, &[(0, 1, f32::NAN)]).is_err());
        assert!(CsrGraph::from_directed_edges(3, &[(0, 1, f32::INFINITY)]).is_err());

        // Zero-weight edges ignored; node 1 has no positive outgoing edges -> dangling
        let small = CsrGraph::from_directed_edges(2, &[(0, 1, 2.0), (1, 0, 0.0)]).unwrap();
        assert_eq!(small.num_nodes(), 2);
        assert_eq!(small.nnz(), 1);
        assert_eq!(small.row_offsets(), &[0, 0, 1]);
        assert_eq!(small.col_indices(), &[0]);
        assert_eq!(small.norm_weights(), &[1.0]);
        assert_eq!(small.dangling_mask(), &[0, 1]);

        // Input validation errors
        let mut out = vec![0.0f32; 2];
        let mut scratch = CsrPprScratch::default();
        assert!(
            small
                .csr_ppr_20iters_cpu_into(&[1.0], 0.85, &mut out, &mut scratch)
                .is_err()
        );
        assert!(
            small
                .csr_ppr_20iters_cpu_into(&[0.5, 0.5], 0.85, &mut [0.0], &mut scratch)
                .is_err()
        );
        assert!(
            small
                .csr_ppr_20iters_cpu_into(&[0.5, 0.5], -0.01, &mut out, &mut scratch)
                .is_err()
        );
        assert!(
            small
                .csr_ppr_20iters_cpu_into(&[0.5, 0.5], 1.0, &mut out, &mut scratch)
                .is_err()
        );
        assert!(
            small
                .csr_ppr_20iters_cpu_into(&[0.5, 0.5], f32::NAN, &mut out, &mut scratch)
                .is_err()
        );

        // Scratch auto-resize from empty default works cleanly on both CPU and scalar oracle
        let mut empty_scratch = CsrPprScratch::default();
        small
            .csr_ppr_20iters_cpu_into(&[1.0, 0.0], 0.85, &mut out, &mut empty_scratch)
            .unwrap();
        let mut scalar_out = vec![0.0f32; 2];
        let mut empty_scratch2 = CsrPprScratch::default();
        small
            .csr_ppr_20iters_scalar_oracle(&[1.0, 0.0], 0.85, &mut scalar_out, &mut empty_scratch2)
            .unwrap();
        for (a, b) in out.iter().zip(scalar_out.iter()) {
            assert!((a - b).abs() <= 1e-6);
        }

        // Exact in-degree boundary sweep (0, 1, 3, 4, 5, 7, 8, 9, 15, 16, 17) to test AVX2-8 & NEON-4 tails
        let degrees = [0usize, 1, 3, 4, 5, 7, 8, 9, 15, 16, 17];
        let n = 20usize;
        let mut edges = Vec::new();
        for (dst, &deg) in degrees.iter().enumerate() {
            for k in 0..deg {
                let src = (k + dst + 1) % n;
                let w = 0.5 + (k as f32) * 0.13;
                edges.push((src, dst, w));
            }
        }
        let mut seed = vec![0.0f32; n];
        for (i, s) in seed.iter_mut().enumerate() {
            *s = (i + 1) as f32;
        }
        let total_seed: f32 = seed.iter().sum();
        for s in &mut seed {
            *s /= total_seed;
        }
        let g = CsrGraph::from_directed_edges(n, &edges).unwrap();
        let (got, _) = g.csr_ppr_20iters(&seed, 0.85).unwrap();
        let expected = forward_push_reference_oracle(n, &edges, &seed, 0.85);
        for (idx, (a, b)) in got.iter().zip(expected.iter()).enumerate() {
            assert!(
                (a - b).abs() <= 1e-6,
                "degree-boundary mismatch at node {idx}: got={a}, expected={b}"
            );
        }
    }

    #[test]
    fn rejects_num_nodes_above_i32_max_and_invalid_gpu_csr_buffers() {
        // S3A-CR-01: prevent negative signed i32 gather offsets in AVX2 `_mm256_i32gather_ps`
        assert!(CsrGraph::from_directed_edges((i32::MAX as usize) + 1, &[]).is_err());

        // S3A-CR-02: validate GPU CSR buffers cleanly before Metal/CUDA FFI
        let mut out = [0.0f32; 2];
        let mask = [0u8, 0];
        let seed = [0.5f32, 0.5];
        let weights = [1.0f32];
        // Valid 2-node 1-edge CSR
        assert_eq!(
            validate_gpu_csr_buffers(2, &[0, 0, 1], &[0], &weights, &mask, &seed, 0.85, &out),
            Some((2, 1))
        );
        // Non-monotone row_offsets
        assert!(
            validate_gpu_csr_buffers(
                2,
                &[0, 2, 1],
                &[0, 1],
                &[0.5, 0.5],
                &mask,
                &seed,
                0.85,
                &out
            )
            .is_none()
        );
        // row_offsets exceeding nnz
        assert!(
            validate_gpu_csr_buffers(2, &[0, 0, 5], &[0], &weights, &mask, &seed, 0.85, &out)
                .is_none()
        );
        // Out-of-range col_index (>= num_nodes)
        assert!(
            validate_gpu_csr_buffers(2, &[0, 0, 1], &[2], &weights, &mask, &seed, 0.85, &out)
                .is_none()
        );
        // num_nodes == u32::MAX rejected (prevents `num_nodes + 1` u32 wrap)
        assert!(
            validate_gpu_csr_buffers(u32::MAX as usize, &[], &[], &[], &[], &[], 0.85, &[])
                .is_none()
        );
        // Safe FFI dispatchers return None on corrupt CSR rather than calling GPU
        assert!(
            metal_backend::try_csr_ppr_20iters(
                2,
                &[0, 0, 1],
                &[9],
                &weights,
                &mask,
                &seed,
                0.85,
                &mut out
            )
            .is_none()
        );
        assert!(
            cuda_backend::try_csr_ppr_20iters(
                2,
                &[0, 0, 1],
                &[9],
                &weights,
                &mask,
                &seed,
                0.85,
                &mut out
            )
            .is_none()
        );
    }
}
