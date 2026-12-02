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

        let mut in_lists: Vec<Vec<(u32, f32)>> = vec![Vec::new(); num_nodes];
        for &(src, dst, weight) in edges {
            if weight <= 0.0 || out_sum[src] <= 0.0 {
                continue;
            }
            let norm = ((weight as f64) / out_sum[src]) as f32;
            in_lists[dst].push((src as u32, norm));
        }

        let dangling_mask: Vec<u8> = out_sum
            .iter()
            .map(|&s| if s <= 0.0 { 1u8 } else { 0u8 })
            .collect();

        let total_nnz: usize = in_lists.iter().map(Vec::len).sum();
        let mut row_offsets = Vec::with_capacity(num_nodes + 1);
        let mut col_indices = Vec::with_capacity(total_nnz);
        let mut norm_weights = Vec::with_capacity(total_nnz);
        row_offsets.push(0u32);
        for mut row in in_lists {
            row.sort_unstable_by_key(|&(u, _)| u);
            for (u, nw) in row {
                col_indices.push(u);
                norm_weights.push(nw);
            }
            row_offsets.push(u32::try_from(col_indices.len()).map_err(|_| "CSR nnz overflow")?);
        }

        Ok(Self {
            num_nodes,
            row_offsets,
            col_indices,
            norm_weights,
            dangling_mask,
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
        let backend = CsrPprBackend::CpuNeonFma;
        #[cfg(target_arch = "x86_64")]
        let backend =
            if std::is_x86_feature_detected!("avx2") && std::is_x86_feature_detected!("fma") {
                CsrPprBackend::CpuAvx2Fma
            } else {
                CsrPprBackend::CpuScalar
            };
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        let backend = CsrPprBackend::CpuScalar;

        let n = self.num_nodes;
        let row_offsets = &self.row_offsets;
        let col_indices = &self.col_indices;
        let norm_weights = &self.norm_weights;
        let dangling = &self.dangling_mask;

        for _ in 0..PPR_DEFAULT_ITERATIONS {
            let dangling_mass: f32 = out_scores
                .iter()
                .zip(dangling.iter())
                .filter_map(|(&r, &is_d)| if is_d != 0 { Some(r) } else { None })
                .sum();
            let teleport = (1.0 - alpha) + alpha * dangling_mass;

            let update_row = |(v, dst): (usize, &mut f32)| {
                let start = row_offsets[v] as usize;
                let end = row_offsets[v + 1] as usize;
                let accum = match backend {
                    CsrPprBackend::CpuNeonFma => {
                        #[cfg(target_arch = "aarch64")]
                        {
                            // SAFETY: AArch64 baseline requires NEON; indices bounded by `col_indices`.
                            unsafe {
                                spmv_row_neon_fma(
                                    out_scores,
                                    &col_indices[start..end],
                                    &norm_weights[start..end],
                                )
                            }
                        }
                        #[cfg(not(target_arch = "aarch64"))]
                        {
                            spmv_row_scalar(
                                out_scores,
                                &col_indices[start..end],
                                &norm_weights[start..end],
                            )
                        }
                    }
                    CsrPprBackend::CpuAvx2Fma => {
                        #[cfg(target_arch = "x86_64")]
                        {
                            if std::is_x86_feature_detected!("avx2")
                                && std::is_x86_feature_detected!("fma")
                            {
                                // SAFETY: runtime verified AVX2 + FMA support and slice bounds match.
                                unsafe {
                                    spmv_row_avx2_fma(
                                        out_scores,
                                        &col_indices[start..end],
                                        &norm_weights[start..end],
                                    )
                                }
                            } else {
                                spmv_row_scalar(
                                    out_scores,
                                    &col_indices[start..end],
                                    &norm_weights[start..end],
                                )
                            }
                        }
                        #[cfg(not(target_arch = "x86_64"))]
                        {
                            spmv_row_scalar(
                                out_scores,
                                &col_indices[start..end],
                                &norm_weights[start..end],
                            )
                        }
                    }
                    _ => spmv_row_scalar(
                        out_scores,
                        &col_indices[start..end],
                        &norm_weights[start..end],
                    ),
                };
                *dst = alpha.mul_add(accum, teleport * seed_mass[v]);
            };

            if n >= 2048 {
                scratch
                    .next_rank
                    .par_iter_mut()
                    .enumerate()
                    .for_each(update_row);
            } else {
                scratch
                    .next_rank
                    .iter_mut()
                    .enumerate()
                    .for_each(update_row);
            }
            out_scores.copy_from_slice(&scratch.next_rank);
        }

        Ok(backend)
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

    fn validate_inputs(
        &self,
        seed_mass: &[f32],
        alpha: f32,
        out_scores: &[f32],
    ) -> Result<(), &'static str> {
        if seed_mass.len() != self.num_nodes || out_scores.len() != self.num_nodes {
            return Err("seed_mass and out_scores must match num_nodes");
        }
        if !alpha.is_finite() || !(0.0..1.0).contains(&alpha) {
            return Err("alpha damping factor must be finite and in [0.0, 1.0)");
        }
        Ok(())
    }
}

#[inline]
fn spmv_row_scalar(rank: &[f32], cols: &[u32], weights: &[f32]) -> f32 {
    let mut accum = 0.0f32;
    for (&c, &w) in cols.iter().zip(weights.iter()) {
        // SAFETY/INVARIANT: constructor validated `c < num_nodes == rank.len()`.
        accum += rank[c as usize] * w;
    }
    accum
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn spmv_row_neon_fma(rank: &[f32], cols: &[u32], weights: &[f32]) -> f32 {
    use core::arch::aarch64::{vaddvq_f32, vdupq_n_f32, vfmaq_f32, vld1q_f32};
    let len = cols.len();
    let mut acc = vdupq_n_f32(0.0);
    let mut i = 0usize;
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
        acc = vfmaq_f32(acc, vr, vw);
        i += 4;
    }
    let mut total = vaddvq_f32(acc);
    while i < len {
        total = rank[cols[i] as usize].mul_add(weights[i], total);
        i += 1;
    }
    total
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,fma")]
unsafe fn spmv_row_avx2_fma(rank: &[f32], cols: &[u32], weights: &[f32]) -> f32 {
    use core::arch::x86_64::{
        _mm256_fmadd_ps, _mm256_i32gather_ps, _mm256_loadu_ps, _mm256_loadu_si256,
        _mm256_setzero_ps, _mm256_storeu_ps,
    };
    let len = cols.len();
    let mut acc = _mm256_setzero_ps();
    let mut i = 0usize;
    while i + 8 <= len {
        // SAFETY: `i + 8 <= len`, `cols[i..i+8]` are all strictly `< rank.len() < i32::MAX`,
        // validated when `CsrGraph` was built.
        let (vr, vw) = unsafe {
            let idx = _mm256_loadu_si256(cols.as_ptr().add(i) as *const _);
            let r_gathered = _mm256_i32gather_ps::<4>(rank.as_ptr(), idx);
            let w_vec = _mm256_loadu_ps(weights.as_ptr().add(i));
            (r_gathered, w_vec)
        };
        acc = _mm256_fmadd_ps(vr, vw, acc);
        i += 8;
    }
    let mut lanes = [0.0f32; 8];
    // SAFETY: `lanes` holds 8 writable `f32`s on stack.
    unsafe {
        _mm256_storeu_ps(lanes.as_mut_ptr(), acc);
    }
    let mut total = lanes.iter().sum::<f32>();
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
}
