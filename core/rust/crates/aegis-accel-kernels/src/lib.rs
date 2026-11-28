//! Self-authored hardware-accelerated kernels for Aegis cognition hot paths:
//!
//! - Contiguous SoA `int8` cosine Top-K and batched `Q=32` dot products with runtime SIMD
//!   dispatch (`aarch64` NEON `vdotq_s32`, `x86_64` AVX-512 VNNI `vpdpbusd`, AVX2 `vpmaddwd`,
//!   and bit-exact scalar oracle fallback).
//! - Sparse CSR Personalized PageRank (`csr_ppr_20iters`) with CPU SIMD (`vfmaq_f32` / AVX2+FMA),
//!   Apple Metal 4 16-lane warp-per-row compute (`N >= 5,000` on macOS), and optional CUDA parity.

pub mod csr_ppr;
pub mod cuda_backend;
pub mod int8_simd;
pub mod metal_backend;

pub use csr_ppr::{
    CsrGraph, CsrPprBackend, CsrPprScratch, METAL_CSR_PPR_MIN_NNZ, METAL_CSR_PPR_MIN_NODES,
    PPR_DEFAULT_ITERATIONS,
};
pub use int8_simd::{
    BATCH_QUERY_TILE, Int8EmbeddingSlab, Int8KernelBackend, PrepackedQueries, SLAB_ROW_ALIGNMENT,
    ScoredNeighbor, dot_i8, dot_i8_scalar, dot_i8_with_backend,
};
