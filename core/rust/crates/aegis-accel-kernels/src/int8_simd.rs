//! Contiguous SoA `int8` embedding similarity, cosine Top-K, and batched `Q=32` dot-product
//! kernels with runtime CPU feature dispatch (`aarch64` NEON `vdotq_s32`, `x86_64` AVX-512
//! VNNI `vpdpbusd`, `x86_64` AVX2 `vpmaddwd`, and bit-exact scalar oracle fallback).

use rayon::prelude::*;

/// Target SIMD width used to zero-pad embedding rows cleanly without tail hazards.
pub const SLAB_ROW_ALIGNMENT: usize = 64;
/// Default query tile batch size matching high-throughput batched search workloads.
pub const BATCH_QUERY_TILE: usize = 32;

/// Selected integer dot-product kernel backend.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Int8KernelBackend {
    NeonDotProd,
    Avx512Vnni,
    Avx2,
    Scalar,
}

impl Int8KernelBackend {
    /// Detect the highest-throughput supported SIMD integer dot-product backend on the host.
    pub fn detect() -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            if std::arch::is_aarch64_feature_detected!("dotprod") {
                return Self::NeonDotProd;
            }
        }
        #[cfg(target_arch = "x86_64")]
        {
            if std::is_x86_feature_detected!("avx512f")
                && std::is_x86_feature_detected!("avx512vnni")
            {
                return Self::Avx512Vnni;
            }
            if std::is_x86_feature_detected!("avx2") {
                return Self::Avx2;
            }
        }
        Self::Scalar
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NeonDotProd => "aarch64-neon-dotprod",
            Self::Avx512Vnni => "x86_64-avx512-vnni",
            Self::Avx2 => "x86_64-avx2",
            Self::Scalar => "scalar",
        }
    }
}

/// Top-K neighbor score returned by [`Int8EmbeddingSlab::cosine_top_k`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ScoredNeighbor {
    pub index: usize,
    pub row_id: u64,
    pub score: f32,
    pub dot: i32,
}

/// Bit-exact scalar reference oracle for `i8 * i8 -> i32` dot product.
#[inline]
pub fn dot_i8_scalar(a: &[i8], b: &[i8]) -> i32 {
    assert_eq!(a.len(), b.len(), "dot_i8_scalar length mismatch");
    let mut sum = 0i32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        sum = sum.wrapping_add((x as i32) * (y as i32));
    }
    sum
}

/// Runtime-dispatched bit-exact `i8 * i8 -> i32` dot product for arbitrary slice lengths.
#[inline]
pub fn dot_i8(a: &[i8], b: &[i8]) -> i32 {
    assert_eq!(a.len(), b.len(), "dot_i8 length mismatch");
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("dotprod") {
            // SAFETY: runtime probe verified `dotprod` support and slice lengths match.
            return unsafe { dot_i8_neon_dotprod(a, b) };
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if a.len() >= 64
            && std::is_x86_feature_detected!("avx512f")
            && std::is_x86_feature_detected!("avx512vnni")
        {
            let n64 = a.len() & !63;
            let head_query_sum: i32 = b[..n64]
                .iter()
                .fold(0i32, |acc, &x| acc.wrapping_add(x as i32));
            // SAFETY: runtime probe verified `avx512f` + `avx512vnni` and lengths match.
            return unsafe { dot_i8_avx512vnni(a, b, head_query_sum) };
        }
        if std::is_x86_feature_detected!("avx2") {
            // SAFETY: runtime probe verified `avx2` support and slice lengths match.
            return unsafe { dot_i8_avx2(a, b) };
        }
    }
    dot_i8_scalar(a, b)
}

/// Compute `i8 * i8 -> i32` dot product forced onto a specific [`Int8KernelBackend`]
/// (falls back to scalar if invoked with a backend unsupported by the running CPU).
pub fn dot_i8_with_backend(a: &[i8], b: &[i8], backend: Int8KernelBackend) -> i32 {
    assert_eq!(a.len(), b.len(), "dot_i8 length mismatch");
    match backend {
        Int8KernelBackend::NeonDotProd => {
            #[cfg(target_arch = "aarch64")]
            {
                if std::arch::is_aarch64_feature_detected!("dotprod") {
                    // SAFETY: runtime probe verified `dotprod` support and slice lengths match.
                    return unsafe { dot_i8_neon_dotprod(a, b) };
                }
            }
            dot_i8_scalar(a, b)
        }
        Int8KernelBackend::Avx512Vnni => {
            #[cfg(target_arch = "x86_64")]
            {
                if std::is_x86_feature_detected!("avx512f")
                    && std::is_x86_feature_detected!("avx512vnni")
                {
                    let n64 = a.len() & !63;
                    let head_query_sum: i32 = b[..n64]
                        .iter()
                        .fold(0i32, |acc, &x| acc.wrapping_add(x as i32));
                    // SAFETY: runtime probe verified `avx512f` + `avx512vnni` and lengths match.
                    return unsafe { dot_i8_avx512vnni(a, b, head_query_sum) };
                }
            }
            dot_i8_with_backend(a, b, Int8KernelBackend::Avx2)
        }
        Int8KernelBackend::Avx2 => {
            #[cfg(target_arch = "x86_64")]
            {
                if std::is_x86_feature_detected!("avx2") {
                    // SAFETY: runtime probe verified `avx2` support and slice lengths match.
                    return unsafe { dot_i8_avx2(a, b) };
                }
            }
            dot_i8_scalar(a, b)
        }
        Int8KernelBackend::Scalar => dot_i8_scalar(a, b),
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "dotprod")]
unsafe fn dot_i8_neon_dotprod(a: &[i8], b: &[i8]) -> i32 {
    use core::arch::aarch64::{vaddq_s32, vaddvq_s32, vdotq_s32, vdupq_n_s32, vld1q_s8};
    let len = a.len();
    let mut acc0 = vdupq_n_s32(0);
    let mut acc1 = vdupq_n_s32(0);
    let mut i = 0usize;
    while i + 32 <= len {
        // SAFETY: `i + 32 <= len` ensures both 16-byte loads stay in bounds.
        let (va0, vb0, va1, vb1) = unsafe {
            (
                vld1q_s8(a.as_ptr().add(i)),
                vld1q_s8(b.as_ptr().add(i)),
                vld1q_s8(a.as_ptr().add(i + 16)),
                vld1q_s8(b.as_ptr().add(i + 16)),
            )
        };
        acc0 = vdotq_s32(acc0, va0, vb0);
        acc1 = vdotq_s32(acc1, va1, vb1);
        i += 32;
    }
    while i + 16 <= len {
        // SAFETY: `i + 16 <= len` ensures the 16-byte load stays in bounds.
        let (va, vb) = unsafe { (vld1q_s8(a.as_ptr().add(i)), vld1q_s8(b.as_ptr().add(i))) };
        acc0 = vdotq_s32(acc0, va, vb);
        i += 16;
    }
    let mut total = vaddvq_s32(vaddq_s32(acc0, acc1));
    while i < len {
        total = total.wrapping_add((a[i] as i32) * (b[i] as i32));
        i += 1;
    }
    total
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn hsum256_epi32(v: core::arch::x86_64::__m256i) -> i32 {
    use core::arch::x86_64::{
        _mm_add_epi32, _mm_cvtsi128_si32, _mm_shuffle_epi32, _mm256_castsi256_si128,
        _mm256_extracti128_si256,
    };
    let lo = _mm256_castsi256_si128(v);
    let hi = _mm256_extracti128_si256::<1>(v);
    let s128 = _mm_add_epi32(lo, hi);
    let shuf = _mm_shuffle_epi32::<0b01_00_11_10>(s128);
    let s64 = _mm_add_epi32(s128, shuf);
    let shuf2 = _mm_shuffle_epi32::<0b00_00_00_01>(s64);
    _mm_cvtsi128_si32(_mm_add_epi32(s64, shuf2))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn dot_i8_avx2(a: &[i8], b: &[i8]) -> i32 {
    use core::arch::x86_64::{
        __m128i, _mm_loadu_si128, _mm256_add_epi32, _mm256_cvtepi8_epi16, _mm256_madd_epi16,
        _mm256_setzero_si256,
    };
    let len = a.len();
    let mut acc0 = _mm256_setzero_si256();
    let mut acc1 = _mm256_setzero_si256();
    let mut i = 0usize;
    let ap = a.as_ptr();
    let bp = b.as_ptr();
    while i + 32 <= len {
        // SAFETY: `i + 32 <= len` keeps both unaligned 128-bit loads in bounds.
        let (lo_a, lo_b, hi_a, hi_b) = unsafe {
            (
                _mm_loadu_si128(ap.add(i) as *const __m128i),
                _mm_loadu_si128(bp.add(i) as *const __m128i),
                _mm_loadu_si128(ap.add(i + 16) as *const __m128i),
                _mm_loadu_si128(bp.add(i + 16) as *const __m128i),
            )
        };
        acc0 = _mm256_add_epi32(
            acc0,
            _mm256_madd_epi16(_mm256_cvtepi8_epi16(lo_a), _mm256_cvtepi8_epi16(lo_b)),
        );
        acc1 = _mm256_add_epi32(
            acc1,
            _mm256_madd_epi16(_mm256_cvtepi8_epi16(hi_a), _mm256_cvtepi8_epi16(hi_b)),
        );
        i += 32;
    }
    while i + 16 <= len {
        // SAFETY: `i + 16 <= len` keeps the unaligned 128-bit load in bounds.
        let (lo_a, lo_b) = unsafe {
            (
                _mm_loadu_si128(ap.add(i) as *const __m128i),
                _mm_loadu_si128(bp.add(i) as *const __m128i),
            )
        };
        acc0 = _mm256_add_epi32(
            acc0,
            _mm256_madd_epi16(_mm256_cvtepi8_epi16(lo_a), _mm256_cvtepi8_epi16(lo_b)),
        );
        i += 16;
    }
    let sum256 = _mm256_add_epi32(acc0, acc1);
    // SAFETY: AVX2 enabled by function target_feature attribute.
    let mut total = unsafe { hsum256_epi32(sum256) };
    while i < len {
        total = total.wrapping_add((a[i] as i32) * (b[i] as i32));
        i += 1;
    }
    total
}

/// Fused 4-query AVX2 kernel loading & sign-extending each 16-byte `row` chunk ONCE across
/// all 4 queries (4x fewer `row` loads & `vpmovsxbw` unpacks, 4 independent ILP accumulators,
/// register-only horizontal reduction with zero stack spills).
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn dot4_i8_avx2(row: &[i8], q: [&[i8]; 4]) -> [i32; 4] {
    use core::arch::x86_64::{
        __m128i, _mm_loadu_si128, _mm256_add_epi32, _mm256_cvtepi8_epi16, _mm256_madd_epi16,
        _mm256_setzero_si256,
    };
    let len = row.len();
    debug_assert_eq!(q[0].len(), len);
    debug_assert_eq!(q[1].len(), len);
    debug_assert_eq!(q[2].len(), len);
    debug_assert_eq!(q[3].len(), len);

    let rp = row.as_ptr();
    let q0p = q[0].as_ptr();
    let q1p = q[1].as_ptr();
    let q2p = q[2].as_ptr();
    let q3p = q[3].as_ptr();

    let mut acc0 = _mm256_setzero_si256();
    let mut acc1 = _mm256_setzero_si256();
    let mut acc2 = _mm256_setzero_si256();
    let mut acc3 = _mm256_setzero_si256();
    let mut i = 0usize;
    while i + 32 <= len {
        // SAFETY: `i + 32 <= len` and all 5 slices share identical `stride` length.
        unsafe {
            let vr0 = _mm256_cvtepi8_epi16(_mm_loadu_si128(rp.add(i) as *const __m128i));
            let vq0_0 = _mm256_cvtepi8_epi16(_mm_loadu_si128(q0p.add(i) as *const __m128i));
            let vq1_0 = _mm256_cvtepi8_epi16(_mm_loadu_si128(q1p.add(i) as *const __m128i));
            let vq2_0 = _mm256_cvtepi8_epi16(_mm_loadu_si128(q2p.add(i) as *const __m128i));
            let vq3_0 = _mm256_cvtepi8_epi16(_mm_loadu_si128(q3p.add(i) as *const __m128i));
            acc0 = _mm256_add_epi32(acc0, _mm256_madd_epi16(vr0, vq0_0));
            acc1 = _mm256_add_epi32(acc1, _mm256_madd_epi16(vr0, vq1_0));
            acc2 = _mm256_add_epi32(acc2, _mm256_madd_epi16(vr0, vq2_0));
            acc3 = _mm256_add_epi32(acc3, _mm256_madd_epi16(vr0, vq3_0));

            let vr1 = _mm256_cvtepi8_epi16(_mm_loadu_si128(rp.add(i + 16) as *const __m128i));
            let vq0_1 = _mm256_cvtepi8_epi16(_mm_loadu_si128(q0p.add(i + 16) as *const __m128i));
            let vq1_1 = _mm256_cvtepi8_epi16(_mm_loadu_si128(q1p.add(i + 16) as *const __m128i));
            let vq2_1 = _mm256_cvtepi8_epi16(_mm_loadu_si128(q2p.add(i + 16) as *const __m128i));
            let vq3_1 = _mm256_cvtepi8_epi16(_mm_loadu_si128(q3p.add(i + 16) as *const __m128i));
            acc0 = _mm256_add_epi32(acc0, _mm256_madd_epi16(vr1, vq0_1));
            acc1 = _mm256_add_epi32(acc1, _mm256_madd_epi16(vr1, vq1_1));
            acc2 = _mm256_add_epi32(acc2, _mm256_madd_epi16(vr1, vq2_1));
            acc3 = _mm256_add_epi32(acc3, _mm256_madd_epi16(vr1, vq3_1));
        }
        i += 32;
    }
    while i + 16 <= len {
        // SAFETY: `i + 16 <= len` and all 5 slices share identical length.
        unsafe {
            let vr = _mm256_cvtepi8_epi16(_mm_loadu_si128(rp.add(i) as *const __m128i));
            acc0 = _mm256_add_epi32(
                acc0,
                _mm256_madd_epi16(
                    vr,
                    _mm256_cvtepi8_epi16(_mm_loadu_si128(q0p.add(i) as *const __m128i)),
                ),
            );
            acc1 = _mm256_add_epi32(
                acc1,
                _mm256_madd_epi16(
                    vr,
                    _mm256_cvtepi8_epi16(_mm_loadu_si128(q1p.add(i) as *const __m128i)),
                ),
            );
            acc2 = _mm256_add_epi32(
                acc2,
                _mm256_madd_epi16(
                    vr,
                    _mm256_cvtepi8_epi16(_mm_loadu_si128(q2p.add(i) as *const __m128i)),
                ),
            );
            acc3 = _mm256_add_epi32(
                acc3,
                _mm256_madd_epi16(
                    vr,
                    _mm256_cvtepi8_epi16(_mm_loadu_si128(q3p.add(i) as *const __m128i)),
                ),
            );
        }
        i += 16;
    }
    // SAFETY: AVX2 enabled by function target_feature attribute.
    let mut out = unsafe {
        [
            hsum256_epi32(acc0),
            hsum256_epi32(acc1),
            hsum256_epi32(acc2),
            hsum256_epi32(acc3),
        ]
    };
    while i < len {
        let rv = row[i] as i32;
        out[0] = out[0].wrapping_add(rv * (q[0][i] as i32));
        out[1] = out[1].wrapping_add(rv * (q[1][i] as i32));
        out[2] = out[2].wrapping_add(rv * (q[2][i] as i32));
        out[3] = out[3].wrapping_add(rv * (q[3][i] as i32));
        i += 1;
    }
    out
}

/// Fused 4-query AArch64 NEON `vdotq_s32` kernel loading each 32-byte `row` chunk ONCE across
/// all 4 queries (4x fewer `row` loads on Apple Silicon / ARMv8.2+ dotprod CPUs).
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "dotprod")]
#[inline]
unsafe fn dot4_i8_neon_dotprod(row: &[i8], q: [&[i8]; 4]) -> [i32; 4] {
    use core::arch::aarch64::{vaddvq_s32, vdotq_s32, vdupq_n_s32, vld1q_s8};
    let len = row.len();
    debug_assert_eq!(q[0].len(), len);
    debug_assert_eq!(q[1].len(), len);
    debug_assert_eq!(q[2].len(), len);
    debug_assert_eq!(q[3].len(), len);

    let rp = row.as_ptr();
    let q0p = q[0].as_ptr();
    let q1p = q[1].as_ptr();
    let q2p = q[2].as_ptr();
    let q3p = q[3].as_ptr();

    let mut acc0 = vdupq_n_s32(0);
    let mut acc1 = vdupq_n_s32(0);
    let mut acc2 = vdupq_n_s32(0);
    let mut acc3 = vdupq_n_s32(0);
    let mut i = 0usize;
    while i + 32 <= len {
        // SAFETY: `i + 32 <= len` and all 5 slices share identical `stride` length.
        unsafe {
            let vr0 = vld1q_s8(rp.add(i));
            acc0 = vdotq_s32(acc0, vr0, vld1q_s8(q0p.add(i)));
            acc1 = vdotq_s32(acc1, vr0, vld1q_s8(q1p.add(i)));
            acc2 = vdotq_s32(acc2, vr0, vld1q_s8(q2p.add(i)));
            acc3 = vdotq_s32(acc3, vr0, vld1q_s8(q3p.add(i)));

            let vr1 = vld1q_s8(rp.add(i + 16));
            acc0 = vdotq_s32(acc0, vr1, vld1q_s8(q0p.add(i + 16)));
            acc1 = vdotq_s32(acc1, vr1, vld1q_s8(q1p.add(i + 16)));
            acc2 = vdotq_s32(acc2, vr1, vld1q_s8(q2p.add(i + 16)));
            acc3 = vdotq_s32(acc3, vr1, vld1q_s8(q3p.add(i + 16)));
        }
        i += 32;
    }
    while i + 16 <= len {
        // SAFETY: `i + 16 <= len` keeps all 16-byte loads in bounds.
        unsafe {
            let vr = vld1q_s8(rp.add(i));
            acc0 = vdotq_s32(acc0, vr, vld1q_s8(q0p.add(i)));
            acc1 = vdotq_s32(acc1, vr, vld1q_s8(q1p.add(i)));
            acc2 = vdotq_s32(acc2, vr, vld1q_s8(q2p.add(i)));
            acc3 = vdotq_s32(acc3, vr, vld1q_s8(q3p.add(i)));
        }
        i += 16;
    }
    let mut out = [
        vaddvq_s32(acc0),
        vaddvq_s32(acc1),
        vaddvq_s32(acc2),
        vaddvq_s32(acc3),
    ];
    while i < len {
        let rv = row[i] as i32;
        out[0] = out[0].wrapping_add(rv * (q[0][i] as i32));
        out[1] = out[1].wrapping_add(rv * (q[1][i] as i32));
        out[2] = out[2].wrapping_add(rv * (q[2][i] as i32));
        out[3] = out[3].wrapping_add(rv * (q[3][i] as i32));
        i += 1;
    }
    out
}

/// Bit-exact `i8 * i8` dot product via AVX-512 VNNI `vpdpbusd` using the exact algebraic
/// bias identity: `a_i8 * b_i8 = ((a_i8 ^ 0x80) as u8) * b_i8 - 128 * b_i8`.
/// `head_query_sum` must equal `b[..a.len() & !63].iter().map(|&x| x as i32).sum()`.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512vnni")]
unsafe fn dot_i8_avx512vnni(a: &[i8], b: &[i8], head_query_sum: i32) -> i32 {
    use core::arch::x86_64::{
        __m512i, _mm512_dpbusd_epi32, _mm512_loadu_si512, _mm512_reduce_add_epi32,
        _mm512_set1_epi8, _mm512_setzero_si512, _mm512_xor_si512,
    };
    let len = a.len();
    let sign_flip = _mm512_set1_epi8(-128i8);
    let mut acc = _mm512_setzero_si512();
    let mut i = 0usize;
    while i + 64 <= len {
        // SAFETY: `i + 64 <= len` guarantees 64-byte unaligned loads stay in bounds.
        let (va, vb) = unsafe {
            (
                _mm512_loadu_si512(a.as_ptr().add(i) as *const __m512i),
                _mm512_loadu_si512(b.as_ptr().add(i) as *const __m512i),
            )
        };
        let biased_a = _mm512_xor_si512(va, sign_flip);
        acc = _mm512_dpbusd_epi32(acc, biased_a, vb);
        i += 64;
    }
    let biased_head = _mm512_reduce_add_epi32(acc);
    let exact_head = biased_head.wrapping_sub(head_query_sum.wrapping_mul(128));
    if i < len {
        // SAFETY: runtime `avx2` is implied on `avx512vnni` CPUs; handle tail via AVX2.
        let tail = unsafe { dot_i8_avx2(&a[i..], &b[i..]) };
        exact_head.wrapping_add(tail)
    } else {
        exact_head
    }
}

/// Contiguous Structure-of-Arrays (SoA) slab of quantized `int8` embedding vectors.
///
/// Metadata arrays (`row_ids`, `inv_norms`, `norm_sq`) are stored separately from
/// `SLAB_ROW_ALIGNMENT`-padded row payloads (`vectors`) so batched SIMD dot-product and
/// cosine scans stream sequential cache lines without struct-field striding or
/// tail-branch hazards.
#[derive(Clone, Debug)]
pub struct Int8EmbeddingSlab {
    rows: usize,
    dim: usize,
    stride: usize,
    vectors: Vec<i8>,
    norm_sq: Vec<u64>,
    inv_norms: Vec<f32>,
    row_ids: Vec<u64>,
}

impl Int8EmbeddingSlab {
    /// Construct a contiguous SoA slab from equal-length `i8` vectors paired with `row_ids`.
    pub fn from_rows(rows: &[&[i8]], row_ids: &[u64]) -> Result<Self, &'static str> {
        if rows.len() != row_ids.len() {
            return Err("row_ids length must match rows length");
        }
        let dim = rows.first().map_or(0, |r| r.len());
        if dim == 0 && !rows.is_empty() {
            return Err("embedding vectors must have positive dimension");
        }
        if rows.iter().any(|r| r.len() != dim) {
            return Err("all embedding vectors in slab must share the same dimension");
        }
        let stride = if dim == 0 {
            0
        } else {
            dim.next_multiple_of(SLAB_ROW_ALIGNMENT)
        };
        let total_bytes = rows
            .len()
            .checked_mul(stride)
            .ok_or("int8 slab buffer size overflow")?;
        let mut vectors = vec![0i8; total_bytes];
        let mut norm_sq = Vec::with_capacity(rows.len());
        let mut inv_norms = Vec::with_capacity(rows.len());
        for (idx, row) in rows.iter().enumerate() {
            let offset = idx * stride;
            vectors[offset..offset + dim].copy_from_slice(row);
            let sq: u64 = row
                .iter()
                .map(|&v| {
                    let x = i64::from(v);
                    (x * x) as u64
                })
                .sum();
            norm_sq.push(sq);
            inv_norms.push(if sq == 0 {
                0.0
            } else {
                (1.0f64 / (sq as f64).sqrt()) as f32
            });
        }
        Ok(Self {
            rows: rows.len(),
            dim,
            stride,
            vectors,
            norm_sq,
            inv_norms,
            row_ids: row_ids.to_vec(),
        })
    }

    pub fn rows(&self) -> usize {
        self.rows
    }

    pub fn dim(&self) -> usize {
        self.dim
    }

    pub fn stride(&self) -> usize {
        self.stride
    }

    pub fn row_slice(&self, idx: usize) -> Option<&[i8]> {
        if idx >= self.rows {
            return None;
        }
        let start = idx * self.stride;
        Some(&self.vectors[start..start + self.dim])
    }

    /// Exact scalar-oracle cosine Top-K search over all rows in the slab.
    pub fn cosine_top_k_scalar(
        &self,
        query: &[i8],
        k: usize,
    ) -> Result<Vec<ScoredNeighbor>, &'static str> {
        self.cosine_top_k_with_backend(query, k, Int8KernelBackend::Scalar)
    }

    /// Cosine Top-K search over all rows using runtime-selected SIMD kernels.
    pub fn cosine_top_k(
        &self,
        query: &[i8],
        k: usize,
    ) -> Result<Vec<ScoredNeighbor>, &'static str> {
        // On aarch64, single-query (Q=1) `vaddvq_s32` horizontal reduction per row regressed
        // vs LLVM auto-vectorized scalar (0.58x on Apple M1 Pro); keep scalar for Q=1 and
        // use 4-query tiled NEON dotprod for Q>=4.
        #[cfg(target_arch = "aarch64")]
        let backend = Int8KernelBackend::Scalar;
        #[cfg(not(target_arch = "aarch64"))]
        let backend = Int8KernelBackend::detect();
        self.cosine_top_k_with_backend(query, k, backend)
    }

    /// Cosine Top-K search forced onto a specific [`Int8KernelBackend`] (falls back to scalar if unsupported).
    pub fn cosine_top_k_with_backend(
        &self,
        query: &[i8],
        k: usize,
        backend: Int8KernelBackend,
    ) -> Result<Vec<ScoredNeighbor>, &'static str> {
        if self.rows == 0 || k == 0 {
            return Ok(Vec::new());
        }
        if query.len() != self.dim {
            return Err("query dimension mismatch");
        }
        let q_sq: u64 = query
            .iter()
            .map(|&v| {
                let x = i64::from(v);
                (x * x) as u64
            })
            .sum();
        let q_inv_norm = if q_sq == 0 {
            0.0
        } else {
            (1.0f64 / (q_sq as f64).sqrt()) as f32
        };
        let mut padded_query = vec![0i8; self.stride];
        padded_query[..self.dim].copy_from_slice(query);
        let q_sum: i32 = padded_query
            .iter()
            .fold(0i32, |acc, &x| acc.wrapping_add(x as i32));

        // Hoist runtime CPU feature dispatch outside the per-row loop.
        let effective = resolve_runtime_backend(backend);
        let q_scale = q_inv_norm;
        let vectors = &self.vectors;
        let stride = self.stride;
        let dim = self.dim;
        let inv_norms = &self.inv_norms;
        let row_ids = &self.row_ids;
        const ROW_TILE: usize = 256;
        // Each 65,536-dim slice has max magnitude 65536 * 128 * 128 = 2^30 < i32::MAX,
        // preventing i32 wraparound in SIMD accumulators when dim >= 131_072.
        const SAFE_I32_DIM_CHUNK: usize = 65_536;

        let mut scored: Vec<ScoredNeighbor> = if dim > SAFE_I32_DIM_CHUNK {
            let score_wide_row = |idx: usize| -> ScoredNeighbor {
                let start = idx * stride;
                let row = &vectors[start..start + dim];
                let mut dot_i64 = 0i64;
                let mut pos = 0usize;
                while pos < dim {
                    let end = (pos + SAFE_I32_DIM_CHUNK).min(dim);
                    dot_i64 += i64::from(dot_i8_with_backend(
                        &row[pos..end],
                        &padded_query[pos..end],
                        effective,
                    ));
                    pos = end;
                }
                let score =
                    ((dot_i64 as f64) * f64::from(q_scale) * f64::from(inv_norms[idx])) as f32;
                let dot = dot_i64.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
                ScoredNeighbor {
                    index: idx,
                    row_id: row_ids[idx],
                    score,
                    dot,
                }
            };
            if self.rows >= 1024 {
                (0..self.rows).into_par_iter().map(score_wide_row).collect()
            } else {
                (0..self.rows).map(score_wide_row).collect()
            }
        } else {
            let score_chunk = |chunk_idx: usize| -> Vec<ScoredNeighbor> {
                let row_start = chunk_idx * ROW_TILE;
                let row_end = (row_start + ROW_TILE).min(self.rows);
                let chunk_rows = row_end - row_start;
                let mut dots = [0i32; ROW_TILE];
                let vec_slice = &vectors[row_start * stride..row_end * stride];
                run_tile1_resolved(
                    vec_slice,
                    stride,
                    &padded_query,
                    q_sum,
                    &mut dots[..chunk_rows],
                    effective,
                );
                let mut local = Vec::with_capacity(chunk_rows);
                for (local_i, &dot) in dots[..chunk_rows].iter().enumerate() {
                    let idx = row_start + local_i;
                    let score = (dot as f32)
                        .algebraic_mul(q_scale)
                        .algebraic_mul(inv_norms[idx]);
                    local.push(ScoredNeighbor {
                        index: idx,
                        row_id: row_ids[idx],
                        score,
                        dot,
                    });
                }
                local
            };

            let num_chunks = self.rows.div_ceil(ROW_TILE);
            if self.rows >= 1024 {
                (0..num_chunks)
                    .into_par_iter()
                    .map(score_chunk)
                    .flatten()
                    .collect()
            } else {
                let mut all = Vec::with_capacity(self.rows);
                for c in 0..num_chunks {
                    all.extend(score_chunk(c));
                }
                all
            }
        };

        let keep = k.min(scored.len());
        if keep < scored.len() {
            scored.select_nth_unstable_by(keep, cmp_scored_neighbor);
            scored.truncate(keep);
        }
        scored.sort_by(cmp_scored_neighbor);
        Ok(scored)
    }

    /// Pre-pack up to arbitrary `queries` into zero-padded row-aligned buffers + sums so hot
    /// callers can invoke [`Self::batch_dot_prepacked_into`] without per-call heap allocations.
    pub fn pack_queries(&self, queries: &[&[i8]]) -> Result<PrepackedQueries, &'static str> {
        if self.dim == 0 && !queries.is_empty() {
            return Err("cannot pack queries for empty-dim slab");
        }
        if queries.iter().any(|q| q.len() != self.dim) {
            return Err("query dimension mismatch in batch");
        }
        let total_bytes = queries
            .len()
            .checked_mul(self.stride)
            .ok_or("packed query buffer size overflow")?;
        let mut data = vec![0i8; total_bytes];
        let mut sums = Vec::with_capacity(queries.len());
        for (q_idx, q) in queries.iter().enumerate() {
            let offset = q_idx * self.stride;
            data[offset..offset + self.dim].copy_from_slice(q);
            sums.push(q.iter().fold(0i32, |acc, &x| acc.wrapping_add(x as i32)));
        }
        Ok(PrepackedQueries {
            count: queries.len(),
            stride: self.stride,
            data,
            sums,
        })
    }

    /// Compute full `[queries.len() * rows]` exact integer dot-product matrix into caller-owned
    /// `out` slice (`out.len() == queries.count * self.rows`) with zero heap allocations.
    pub fn batch_dot_prepacked_into(
        &self,
        queries: &PrepackedQueries,
        out: &mut [i32],
        backend: Int8KernelBackend,
    ) -> Result<(), &'static str> {
        if queries.stride != self.stride {
            return Err("prepacked query stride mismatch");
        }
        let expected = queries
            .count
            .checked_mul(self.rows)
            .ok_or("batch output size overflow")?;
        if out.len() != expected {
            return Err("output buffer length mismatch");
        }
        if queries.count == 0 || self.rows == 0 {
            return Ok(());
        }

        // Hoist runtime CPU feature detection ONCE outside all query tiles & row loops.
        let effective = resolve_runtime_backend(backend);

        // Tile 4 queries per pass over slab rows to keep active vectors in L1/L2 cache
        // while reusing each loaded `row` across 4 independent SIMD accumulators.
        let stride = self.stride;
        let rows = self.rows;
        let vectors = &self.vectors;
        let compute_tile = |q_base: usize, tile_out: &mut [i32]| {
            let tile_q = (tile_out.len() / rows).min(4);
            let q0 = &queries.data[q_base * stride..(q_base + 1) * stride];
            let s0 = queries.sums[q_base];
            if tile_q == 4 {
                let q1 = &queries.data[(q_base + 1) * stride..(q_base + 2) * stride];
                let q2 = &queries.data[(q_base + 2) * stride..(q_base + 3) * stride];
                let q3 = &queries.data[(q_base + 3) * stride..(q_base + 4) * stride];
                let qs = [q0, q1, q2, q3];
                let sums = [
                    s0,
                    queries.sums[q_base + 1],
                    queries.sums[q_base + 2],
                    queries.sums[q_base + 3],
                ];
                let (r0, rest) = tile_out.split_at_mut(rows);
                let (r1, rest) = rest.split_at_mut(rows);
                let (r2, r3) = rest.split_at_mut(rows);
                run_tile4_resolved(vectors, stride, rows, qs, sums, [r0, r1, r2, r3], effective);
            } else {
                for local_q in 0..tile_q {
                    let q =
                        &queries.data[(q_base + local_q) * stride..(q_base + local_q + 1) * stride];
                    let qs = queries.sums[q_base + local_q];
                    let row_out = &mut tile_out[local_q * rows..(local_q + 1) * rows];
                    run_tile1_resolved(vectors, stride, q, qs, row_out, effective);
                }
            }
        };

        let chunk_elems = 4 * rows;
        if rows >= 2048 && queries.count >= 4 {
            out.par_chunks_mut(chunk_elems)
                .enumerate()
                .for_each(|(tile_idx, tile_out)| {
                    compute_tile(tile_idx * 4, tile_out);
                });
        } else {
            for (tile_idx, tile_out) in out.chunks_mut(chunk_elems).enumerate() {
                compute_tile(tile_idx * 4, tile_out);
            }
        }
        Ok(())
    }

    /// Batched `Q=32` (or arbitrary query count) integer dot-product returning exact argmax
    /// `(best_row_index, best_row_id, best_dot)` for each query.
    pub fn batch_dot_argmax(
        &self,
        queries: &[&[i8]],
        backend: Int8KernelBackend,
    ) -> Result<Vec<(usize, u64, i32)>, &'static str> {
        if self.rows == 0 || queries.is_empty() {
            return Ok(Vec::new());
        }
        let packed = self.pack_queries(queries)?;
        let mut matrix = vec![0i32; packed.count * self.rows];
        self.batch_dot_prepacked_into(&packed, &mut matrix, backend)?;
        let mut best = Vec::with_capacity(packed.count);
        for q_scores in matrix.chunks_exact(self.rows) {
            let mut best_idx = 0usize;
            let mut best_dot = q_scores[0];
            for (idx, &dot) in q_scores.iter().enumerate().skip(1) {
                if dot > best_dot {
                    best_dot = dot;
                    best_idx = idx;
                }
            }
            best.push((best_idx, self.row_ids[best_idx], best_dot));
        }
        Ok(best)
    }

    /// Reference scalar-oracle batch dot-product argmax.
    pub fn batch_dot_argmax_scalar(
        &self,
        queries: &[&[i8]],
    ) -> Result<Vec<(usize, u64, i32)>, &'static str> {
        self.batch_dot_argmax(queries, Int8KernelBackend::Scalar)
    }

    pub fn norm_sq_slice(&self) -> &[u64] {
        &self.norm_sq
    }
}

/// Zero-padded query batch aligned to [`SLAB_ROW_ALIGNMENT`] for repeated batched queries.
#[derive(Clone, Debug)]
pub struct PrepackedQueries {
    count: usize,
    stride: usize,
    data: Vec<i8>,
    sums: Vec<i32>,
}

impl PrepackedQueries {
    pub fn count(&self) -> usize {
        self.count
    }
}

#[inline]
fn cmp_scored_neighbor(a: &ScoredNeighbor, b: &ScoredNeighbor) -> std::cmp::Ordering {
    b.score
        .total_cmp(&a.score)
        .then_with(|| a.index.cmp(&b.index))
}

/// Resolve `requested` once against runtime CPU features so hot inner loops never
/// re-execute `is_x86_feature_detected!` / `is_aarch64_feature_detected!` per row.
#[inline]
fn resolve_runtime_backend(requested: Int8KernelBackend) -> Int8KernelBackend {
    match requested {
        Int8KernelBackend::NeonDotProd => {
            #[cfg(target_arch = "aarch64")]
            {
                if std::arch::is_aarch64_feature_detected!("dotprod") {
                    return Int8KernelBackend::NeonDotProd;
                }
            }
            Int8KernelBackend::Scalar
        }
        Int8KernelBackend::Avx512Vnni => {
            #[cfg(target_arch = "x86_64")]
            {
                if std::is_x86_feature_detected!("avx512f")
                    && std::is_x86_feature_detected!("avx512vnni")
                {
                    return Int8KernelBackend::Avx512Vnni;
                }
                if std::is_x86_feature_detected!("avx2") {
                    return Int8KernelBackend::Avx2;
                }
            }
            Int8KernelBackend::Scalar
        }
        Int8KernelBackend::Avx2 => {
            #[cfg(target_arch = "x86_64")]
            {
                if std::is_x86_feature_detected!("avx2") {
                    return Int8KernelBackend::Avx2;
                }
            }
            Int8KernelBackend::Scalar
        }
        Int8KernelBackend::Scalar => Int8KernelBackend::Scalar,
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn run_tile4_avx2(vectors: &[i8], stride: usize, q: [&[i8]; 4], out: [&mut [i32]; 4]) {
    let [r0, r1, r2, r3] = out;
    for (row_idx, row) in vectors.chunks_exact(stride).enumerate() {
        // SAFETY: AVX2 verified by caller; `chunks_exact(stride)` guarantees `row.len() == stride == q[*].len()`.
        let [d0, d1, d2, d3] = unsafe { dot4_i8_avx2(row, q) };
        r0[row_idx] = d0;
        r1[row_idx] = d1;
        r2[row_idx] = d2;
        r3[row_idx] = d3;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn run_tile1_avx2(vectors: &[i8], stride: usize, q: &[i8], out: &mut [i32]) {
    for (row, dst) in vectors.chunks_exact(stride).zip(out.iter_mut()) {
        // SAFETY: AVX2 verified by caller; `row.len() == stride == q.len()`.
        *dst = unsafe { dot_i8_avx2(row, q) };
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512vnni")]
unsafe fn run_tile4_avx512vnni(
    vectors: &[i8],
    stride: usize,
    q: [&[i8]; 4],
    q_sums: [i32; 4],
    out: [&mut [i32]; 4],
) {
    let [r0, r1, r2, r3] = out;
    for (row_idx, row) in vectors.chunks_exact(stride).enumerate() {
        // SAFETY: AVX-512 VNNI verified by caller; `stride` is a multiple of 64.
        let [d0, d1, d2, d3] = unsafe { dot4_i8_avx512vnni(row, q, q_sums) };
        r0[row_idx] = d0;
        r1[row_idx] = d1;
        r2[row_idx] = d2;
        r3[row_idx] = d3;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512vnni")]
unsafe fn run_tile1_avx512vnni(
    vectors: &[i8],
    stride: usize,
    q: &[i8],
    q_sum: i32,
    out: &mut [i32],
) {
    for (row, dst) in vectors.chunks_exact(stride).zip(out.iter_mut()) {
        // SAFETY: AVX-512 VNNI verified by caller; `stride` is a multiple of 64.
        *dst = unsafe { dot_i8_avx512vnni(row, q, q_sum) };
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "dotprod")]
unsafe fn run_tile4_neon_dotprod(
    vectors: &[i8],
    stride: usize,
    q: [&[i8]; 4],
    out: [&mut [i32]; 4],
) {
    let [r0, r1, r2, r3] = out;
    for (row_idx, row) in vectors.chunks_exact(stride).enumerate() {
        // SAFETY: NEON dotprod verified by caller; `row.len() == stride == q[*].len()`.
        let [d0, d1, d2, d3] = unsafe { dot4_i8_neon_dotprod(row, q) };
        r0[row_idx] = d0;
        r1[row_idx] = d1;
        r2[row_idx] = d2;
        r3[row_idx] = d3;
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "dotprod")]
unsafe fn run_tile1_neon_dotprod(vectors: &[i8], stride: usize, q: &[i8], out: &mut [i32]) {
    for (row, dst) in vectors.chunks_exact(stride).zip(out.iter_mut()) {
        // SAFETY: NEON dotprod verified by caller; `row.len() == stride == q.len()`.
        *dst = unsafe { dot_i8_neon_dotprod(row, q) };
    }
}

#[inline]
fn run_tile4_resolved(
    vectors: &[i8],
    stride: usize,
    rows: usize,
    q: [&[i8]; 4],
    q_sums: [i32; 4],
    out: [&mut [i32]; 4],
    resolved: Int8KernelBackend,
) {
    debug_assert_eq!(vectors.len(), rows * stride);
    debug_assert_eq!(out[0].len(), rows);
    debug_assert_eq!(out[1].len(), rows);
    debug_assert_eq!(out[2].len(), rows);
    debug_assert_eq!(out[3].len(), rows);
    match resolved {
        Int8KernelBackend::Avx512Vnni => {
            #[cfg(target_arch = "x86_64")]
            {
                // SAFETY: `resolved` was returned by `resolve_runtime_backend` confirming AVX-512 VNNI.
                unsafe { run_tile4_avx512vnni(vectors, stride, q, q_sums, out) };
                return;
            }
            #[cfg(not(target_arch = "x86_64"))]
            let _ = q_sums;
        }
        Int8KernelBackend::Avx2 => {
            #[cfg(target_arch = "x86_64")]
            {
                let _ = q_sums;
                // SAFETY: `resolved` was returned by `resolve_runtime_backend` confirming AVX2.
                unsafe { run_tile4_avx2(vectors, stride, q, out) };
                return;
            }
            #[cfg(not(target_arch = "x86_64"))]
            let _ = q_sums;
        }
        Int8KernelBackend::NeonDotProd => {
            #[cfg(target_arch = "aarch64")]
            {
                let _ = q_sums;
                // SAFETY: `resolved` was returned by `resolve_runtime_backend` confirming NEON dotprod.
                unsafe { run_tile4_neon_dotprod(vectors, stride, q, out) };
                return;
            }
            #[cfg(not(target_arch = "aarch64"))]
            let _ = q_sums;
        }
        Int8KernelBackend::Scalar => {
            let _ = q_sums;
        }
    }
    let [r0, r1, r2, r3] = out;
    for (row_idx, row) in vectors.chunks_exact(stride).enumerate() {
        r0[row_idx] = dot_i8_scalar(row, q[0]);
        r1[row_idx] = dot_i8_scalar(row, q[1]);
        r2[row_idx] = dot_i8_scalar(row, q[2]);
        r3[row_idx] = dot_i8_scalar(row, q[3]);
    }
}

#[inline]
fn run_tile1_resolved(
    vectors: &[i8],
    stride: usize,
    q: &[i8],
    q_sum: i32,
    out: &mut [i32],
    resolved: Int8KernelBackend,
) {
    match resolved {
        Int8KernelBackend::Avx512Vnni => {
            #[cfg(target_arch = "x86_64")]
            {
                // SAFETY: `resolved` confirmed AVX-512 VNNI.
                unsafe { run_tile1_avx512vnni(vectors, stride, q, q_sum, out) };
                return;
            }
            #[cfg(not(target_arch = "x86_64"))]
            let _ = q_sum;
        }
        Int8KernelBackend::Avx2 => {
            #[cfg(target_arch = "x86_64")]
            {
                let _ = q_sum;
                // SAFETY: `resolved` confirmed AVX2.
                unsafe { run_tile1_avx2(vectors, stride, q, out) };
                return;
            }
            #[cfg(not(target_arch = "x86_64"))]
            let _ = q_sum;
        }
        Int8KernelBackend::NeonDotProd => {
            #[cfg(target_arch = "aarch64")]
            {
                let _ = q_sum;
                // SAFETY: `resolved` confirmed NEON dotprod.
                unsafe { run_tile1_neon_dotprod(vectors, stride, q, out) };
                return;
            }
            #[cfg(not(target_arch = "aarch64"))]
            let _ = q_sum;
        }
        Int8KernelBackend::Scalar => {
            let _ = q_sum;
        }
    }
    for (row, dst) in vectors.chunks_exact(stride).zip(out.iter_mut()) {
        *dst = dot_i8_scalar(row, q);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512vnni")]
unsafe fn dot4_i8_avx512vnni(row: &[i8], q: [&[i8]; 4], q_sums: [i32; 4]) -> [i32; 4] {
    use core::arch::x86_64::{
        __m512i, _mm512_dpbusd_epi32, _mm512_loadu_si512, _mm512_reduce_add_epi32,
        _mm512_set1_epi8, _mm512_setzero_si512, _mm512_xor_si512,
    };
    let len = row.len();
    let sign_flip = _mm512_set1_epi8(-128i8);
    let mut acc0 = _mm512_setzero_si512();
    let mut acc1 = _mm512_setzero_si512();
    let mut acc2 = _mm512_setzero_si512();
    let mut acc3 = _mm512_setzero_si512();
    let mut i = 0usize;
    while i + 64 <= len {
        // SAFETY: `row` and all `q[0..4]` have identical 64-byte padded `stride` length.
        let (vr, v0, v1, v2, v3) = unsafe {
            (
                _mm512_loadu_si512(row.as_ptr().add(i) as *const __m512i),
                _mm512_loadu_si512(q[0].as_ptr().add(i) as *const __m512i),
                _mm512_loadu_si512(q[1].as_ptr().add(i) as *const __m512i),
                _mm512_loadu_si512(q[2].as_ptr().add(i) as *const __m512i),
                _mm512_loadu_si512(q[3].as_ptr().add(i) as *const __m512i),
            )
        };
        let biased_row = _mm512_xor_si512(vr, sign_flip);
        acc0 = _mm512_dpbusd_epi32(acc0, biased_row, v0);
        acc1 = _mm512_dpbusd_epi32(acc1, biased_row, v1);
        acc2 = _mm512_dpbusd_epi32(acc2, biased_row, v2);
        acc3 = _mm512_dpbusd_epi32(acc3, biased_row, v3);
        i += 64;
    }
    [
        _mm512_reduce_add_epi32(acc0).wrapping_sub(q_sums[0].wrapping_mul(128)),
        _mm512_reduce_add_epi32(acc1).wrapping_sub(q_sums[1].wrapping_mul(128)),
        _mm512_reduce_add_epi32(acc2).wrapping_sub(q_sums[2].wrapping_mul(128)),
        _mm512_reduce_add_epi32(acc3).wrapping_sub(q_sums[3].wrapping_mul(128)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deterministic_i8_vec(seed: u64, len: usize) -> Vec<i8> {
        let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            s = s.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            out.push(((s >> 56) as u8) as i8);
        }
        out
    }

    #[test]
    fn dot_i8_simd_is_bit_exact_with_scalar_oracle_across_lengths_and_extrema() {
        let active = Int8KernelBackend::detect();
        let all_backends = [
            Int8KernelBackend::Scalar,
            active,
            Int8KernelBackend::Avx2,
            Int8KernelBackend::Avx512Vnni,
            Int8KernelBackend::NeonDotProd,
        ];

        // Cover every length 0..=66 (all W-1, W, W+1 for W=16, 32, 64) plus multi-block tails
        #[cfg(miri)]
        let lengths: Vec<usize> = (0..=34).chain([63, 64, 65]).collect();
        #[cfg(not(miri))]
        let lengths: Vec<usize> = (0..=66)
            .chain([95, 96, 97, 127, 128, 129, 255, 256, 257, 515])
            .collect();

        for len in lengths {
            let a = deterministic_i8_vec(0x1234 + len as u64, len);
            let b = deterministic_i8_vec(0x5678 + len as u64, len);
            let oracle = dot_i8_scalar(&a, &b);
            assert_eq!(
                dot_i8(&a, &b),
                oracle,
                "failed runtime dispatch at len={len}"
            );
            for backend in all_backends {
                assert_eq!(
                    dot_i8_with_backend(&a, &b, backend),
                    oracle,
                    "failed backend {backend:?} at len={len}"
                );
            }
            // Asymmetric swap check (critical for VNNI sign-bias symmetry)
            let swap_oracle = dot_i8_scalar(&b, &a);
            assert_eq!(swap_oracle, oracle);
            assert_eq!(dot_i8(&b, &a), swap_oracle);
            assert_eq!(
                dot_i8_with_backend(&b, &a, Int8KernelBackend::Avx512Vnni),
                swap_oracle
            );
        }

        // Unaligned offset sweep (+1..+63 on native, representative offsets under Miri)
        let big_a = deterministic_i8_vec(0xA116_0001, 192);
        let big_b = deterministic_i8_vec(0xB227_0002, 192);
        #[cfg(miri)]
        let offsets: &[usize] = &[1, 3, 7, 15, 17, 31, 33];
        #[cfg(not(miri))]
        let offsets: Vec<usize> = (1..=63).collect();
        for &off_a in offsets.iter() {
            let off_b = (off_a * 7 + 3) % 64;
            for len in [1usize, 15, 16, 17, 31, 32, 33, 63, 64, 65] {
                let sa = &big_a[off_a..off_a + len];
                let sb = &big_b[off_b..off_b + len];
                let oracle = dot_i8_scalar(sa, sb);
                assert_eq!(dot_i8(sa, sb), oracle, "unaligned off_a={off_a} len={len}");
                assert_eq!(dot_i8_with_backend(sa, sb, Int8KernelBackend::Avx2), oracle);
                assert_eq!(
                    dot_i8_with_backend(sa, sb, Int8KernelBackend::Avx512Vnni),
                    oracle
                );
            }
        }

        // Single-lane impulse sweep: kills ANY dropped/swapped lane, accumulator merge, or tail mutation
        #[cfg(miri)]
        let impulse_lens: &[usize] = &[17, 33, 65];
        #[cfg(not(miri))]
        let impulse_lens: &[usize] = &[17, 33, 65, 97];
        for &len in impulse_lens {
            let mut a = vec![0i8; len];
            let mut b = vec![0i8; len];
            for pos in 0..len {
                let va = match pos % 4 {
                    0 => i8::MIN,
                    1 => i8::MAX,
                    2 => -73,
                    _ => 59,
                };
                let vb = match pos % 3 {
                    0 => i8::MAX,
                    1 => i8::MIN,
                    _ => -41,
                };
                a[pos] = va;
                b[pos] = vb;
                let expected = (va as i32) * (vb as i32);
                assert_eq!(dot_i8_scalar(&a, &b), expected);
                for backend in all_backends {
                    assert_eq!(
                        dot_i8_with_backend(&a, &b, backend),
                        expected,
                        "impulse mismatch backend={backend:?} len={len} pos={pos}"
                    );
                    assert_eq!(
                        dot_i8_with_backend(&b, &a, backend),
                        expected,
                        "swapped impulse mismatch backend={backend:?} len={len} pos={pos}"
                    );
                }
                a[pos] = 0;
                b[pos] = 0;
            }
        }

        // Extrema (-128 * -128, -128 * 127, 127 * -128, 127 * 127) across vector-width boundaries
        for len in [1usize, 15, 16, 17, 31, 32, 33, 63, 64, 65, 129] {
            let all_min = vec![i8::MIN; len];
            let all_max = vec![i8::MAX; len];
            let alt_a: Vec<i8> = (0..len)
                .map(|i| if i % 2 == 0 { i8::MIN } else { i8::MAX })
                .collect();
            let alt_b: Vec<i8> = (0..len)
                .map(|i| if i % 2 == 0 { i8::MAX } else { i8::MIN })
                .collect();

            for (lhs, rhs, expected) in [
                (&all_min, &all_min, (len as i32) * 128 * 128),
                (&all_max, &all_max, (len as i32) * 127 * 127),
                (&all_min, &all_max, (len as i32) * (-128) * 127),
                (&all_max, &all_min, (len as i32) * 127 * (-128)),
                (&alt_a, &alt_b, (len as i32) * (-128) * 127),
            ] {
                assert_eq!(dot_i8_scalar(lhs, rhs), expected);
                for backend in all_backends {
                    assert_eq!(
                        dot_i8_with_backend(lhs, rhs, backend),
                        expected,
                        "extrema failed backend={backend:?} len={len}"
                    );
                }
            }
        }
    }

    #[test]
    #[should_panic(expected = "length mismatch")]
    fn dot_i8_scalar_length_mismatch_panics() {
        let _ = dot_i8_scalar(&[1, 2], &[1]);
    }

    #[test]
    #[should_panic(expected = "length mismatch")]
    fn dot_i8_length_mismatch_panics() {
        let _ = dot_i8(&[1, 2], &[1]);
    }

    #[test]
    fn int8_slab_validation_tie_breaks_zero_vectors_and_remainder_query_tiles() {
        // Backend metadata
        assert_eq!(
            Int8KernelBackend::NeonDotProd.as_str(),
            "aarch64-neon-dotprod"
        );
        assert_eq!(Int8KernelBackend::Avx512Vnni.as_str(), "x86_64-avx512-vnni");
        assert_eq!(Int8KernelBackend::Avx2.as_str(), "x86_64-avx2");
        assert_eq!(Int8KernelBackend::Scalar.as_str(), "scalar");
        assert!(!Int8KernelBackend::detect().as_str().is_empty());

        // Validation error branches
        assert!(Int8EmbeddingSlab::from_rows(&[&[1i8, 2][..]], &[1, 2]).is_err());
        assert!(Int8EmbeddingSlab::from_rows(&[&[][..]], &[1]).is_err());
        assert!(Int8EmbeddingSlab::from_rows(&[&[1i8, 2][..], &[1i8][..]], &[1, 2]).is_err());

        // Empty slab contracts
        let empty = Int8EmbeddingSlab::from_rows(&[], &[]).expect("empty slab");
        assert_eq!(empty.rows(), 0);
        assert_eq!(empty.dim(), 0);
        assert_eq!(empty.stride(), 0);
        assert!(empty.row_slice(0).is_none());
        assert!(empty.norm_sq_slice().is_empty());
        assert!(empty.cosine_top_k(&[], 5).expect("empty topk").is_empty());
        assert!(
            empty
                .batch_dot_argmax(&[], Int8KernelBackend::Scalar)
                .expect("empty argmax")
                .is_empty()
        );
        assert!(empty.pack_queries(&[&[1i8][..]]).is_err());
        let empty_packed = empty.pack_queries(&[]).expect("empty pack");
        assert_eq!(empty_packed.count(), 0);
        let mut empty_out = Vec::new();
        empty
            .batch_dot_prepacked_into(&empty_packed, &mut empty_out, Int8KernelBackend::Scalar)
            .expect("empty mat");

        // Exact cosine ordering, tie-breaking by ascending index, zero-vector safety, negative dots
        let r0 = [3i8, 4, 0, 0]; // norm^2 = 25
        let r1 = [3i8, 4, 0, 0]; // identical score to r0 -> must sort index 0 before index 1
        let r2 = [0i8, 0, 0, 0]; // zero vector -> score 0.0 (no NaN)
        let r3 = [-3i8, -4, 0, 0]; // opposite direction -> score -1.0
        let r4 = [-10i8, 0, 0, 0]; // negative dot with [3, 4, 0, 0]
        let slab = Int8EmbeddingSlab::from_rows(
            &[&r0[..], &r1[..], &r2[..], &r3[..], &r4[..]],
            &[100, 101, 102, 103, 104],
        )
        .expect("slab");
        assert_eq!(slab.rows(), 5);
        assert_eq!(slab.dim(), 4);
        assert_eq!(slab.stride(), SLAB_ROW_ALIGNMENT);
        assert_eq!(slab.row_slice(0), Some(&r0[..]));
        assert_eq!(slab.row_slice(4), Some(&r4[..]));
        assert_eq!(slab.row_slice(5), None);
        assert_eq!(slab.norm_sq_slice(), &[25, 25, 0, 25, 100]);

        // k == 0 and query dim mismatch
        assert!(slab.cosine_top_k(&[3, 4, 0, 0], 0).unwrap().is_empty());
        assert!(slab.cosine_top_k(&[3, 4], 2).is_err());

        // Full k > rows ordering & tie-break verification
        let top = slab.cosine_top_k(&[3, 4, 0, 0], 10).unwrap();
        assert_eq!(top.len(), 5);
        assert_eq!(top[0].index, 0);
        assert_eq!(top[0].row_id, 100);
        assert_eq!(top[0].dot, 25);
        assert!((top[0].score - 1.0).abs() <= 1e-6);
        assert_eq!(top[1].index, 1);
        assert_eq!(top[1].row_id, 101);
        assert!((top[1].score - 1.0).abs() <= 1e-6);
        assert_eq!(top[2].index, 2);
        assert_eq!(top[2].score, 0.0);
        assert_eq!(top[3].index, 4);
        assert!((top[3].score - (-0.6)).abs() <= 1e-6);
        assert_eq!(top[4].index, 3);
        assert!((top[4].score - (-1.0)).abs() <= 1e-6);

        // Zero query -> all scores finite 0.0 in index order
        let zero_top = slab.cosine_top_k(&[0, 0, 0, 0], 3).unwrap();
        assert_eq!(zero_top.len(), 3);
        assert!(zero_top.iter().all(|n| n.score == 0.0 && n.dot == 0));
        assert_eq!(
            zero_top.iter().map(|n| n.index).collect::<Vec<_>>(),
            vec![0, 1, 2]
        );

        // Pack & output error checks
        assert!(slab.pack_queries(&[&[1i8, 2][..]]).is_err());
        let wide_row = vec![1i8; 80];
        let wide_slab = Int8EmbeddingSlab::from_rows(&[wide_row.as_slice()], &[1]).unwrap();
        let wide_packed = wide_slab.pack_queries(&[wide_row.as_slice()]).unwrap();
        let mut wrong_stride_out = vec![0i32; 5];
        assert!(
            slab.batch_dot_prepacked_into(
                &wide_packed,
                &mut wrong_stride_out,
                Int8KernelBackend::Scalar
            )
            .is_err()
        );
        let q1 = [3i8, 4, 0, 0];
        let packed1 = slab.pack_queries(&[&q1[..]]).unwrap();
        assert_eq!(packed1.count(), 1);
        let mut bad_len_out = vec![0i32; 4];
        assert!(
            slab.batch_dot_prepacked_into(&packed1, &mut bad_len_out, Int8KernelBackend::Scalar)
                .is_err()
        );

        // Non-multiple-of-4 query tile counts (Q = 1, 2, 3, 5, 7) + all-negative dots & tie-break
        let neg_slab = Int8EmbeddingSlab::from_rows(
            &[
                &[-5i8, 0, 0, 0][..],
                &[-2i8, 0, 0, 0][..],
                &[-2i8, 0, 0, 0][..],
            ],
            &[200, 201, 202],
        )
        .unwrap();
        let neg_argmax = neg_slab
            .batch_dot_argmax(&[&[1i8, 0, 0, 0][..]], Int8KernelBackend::detect())
            .unwrap();
        // Best dot is -2 (NOT 0!), and tie between index 1 and index 2 picks earliest index 1
        assert_eq!(neg_argmax, vec![(1, 201, -2)]);

        for q_count in [1usize, 2, 3, 5, 7] {
            let owned_q: Vec<Vec<i8>> = (0..q_count)
                .map(|i| deterministic_i8_vec(0x7000 + i as u64, 4))
                .collect();
            let q_refs: Vec<&[i8]> = owned_q.iter().map(Vec::as_slice).collect();
            let packed = slab.pack_queries(&q_refs).unwrap();
            assert_eq!(packed.count(), q_count);
            let mut out_scalar = vec![0i32; q_count * slab.rows()];
            let mut out_simd = vec![0i32; q_count * slab.rows()];
            slab.batch_dot_prepacked_into(&packed, &mut out_scalar, Int8KernelBackend::Scalar)
                .unwrap();
            for backend in [
                Int8KernelBackend::detect(),
                Int8KernelBackend::Avx2,
                Int8KernelBackend::Avx512Vnni,
                Int8KernelBackend::NeonDotProd,
            ] {
                slab.batch_dot_prepacked_into(&packed, &mut out_simd, backend)
                    .unwrap();
                assert_eq!(
                    out_simd, out_scalar,
                    "q_count={q_count} backend={backend:?}"
                );
            }
            assert_eq!(
                slab.batch_dot_argmax(&q_refs, Int8KernelBackend::detect())
                    .unwrap(),
                slab.batch_dot_argmax_scalar(&q_refs).unwrap()
            );
        }
    }

    #[test]
    fn int8_slab_cosine_topk_and_q32_batch_match_scalar_oracle() {
        // Bound heavy slab loops under Miri ONLY so Miri finishes rapidly without weakening native coverage.
        #[cfg(miri)]
        let (rows, dim, q_count) = (16usize, 70usize, 5usize);
        #[cfg(not(miri))]
        let (rows, dim, q_count) = (512usize, 96usize, BATCH_QUERY_TILE);

        let owned_rows: Vec<Vec<i8>> = (0..rows)
            .map(|r| deterministic_i8_vec(0xDEAD_BEEF + r as u64, dim))
            .collect();
        let row_refs: Vec<&[i8]> = owned_rows.iter().map(|v| v.as_slice()).collect();
        let row_ids: Vec<u64> = (0..rows as u64).map(|r| 10_000 + r).collect();
        let slab = Int8EmbeddingSlab::from_rows(&row_refs, &row_ids).expect("slab");
        assert_eq!(slab.stride(), 128);

        let query = deterministic_i8_vec(0xCAFE, dim);
        let top_k = 10usize.min(rows);
        let top_oracle = slab
            .cosine_top_k_scalar(&query, top_k)
            .expect("scalar topk");
        let top_simd = slab.cosine_top_k(&query, top_k).expect("simd topk");
        assert_eq!(top_simd.len(), top_k);
        for (a, b) in top_simd.iter().zip(top_oracle.iter()) {
            assert_eq!(a.index, b.index);
            assert_eq!(a.row_id, b.row_id);
            assert_eq!(a.dot, b.dot);
            assert!((a.score - b.score).abs() <= 1e-6);
        }

        let owned_queries: Vec<Vec<i8>> = (0..q_count)
            .map(|q| deterministic_i8_vec(0xBEEF + q as u64, dim))
            .collect();
        let query_refs: Vec<&[i8]> = owned_queries.iter().map(|v| v.as_slice()).collect();
        let batch_oracle = slab
            .batch_dot_argmax_scalar(&query_refs)
            .expect("oracle batch");
        let batch_simd = slab
            .batch_dot_argmax(&query_refs, Int8KernelBackend::detect())
            .expect("simd batch");
        assert_eq!(batch_simd, batch_oracle);

        let packed = slab.pack_queries(&query_refs).expect("pack");
        let mut mat_oracle = vec![0i32; q_count * rows];
        let mut mat_simd = vec![0i32; q_count * rows];
        slab.batch_dot_prepacked_into(&packed, &mut mat_oracle, Int8KernelBackend::Scalar)
            .expect("oracle matrix");
        for backend in [
            Int8KernelBackend::Avx2,
            Int8KernelBackend::Avx512Vnni,
            Int8KernelBackend::NeonDotProd,
        ] {
            slab.batch_dot_prepacked_into(&packed, &mut mat_simd, backend)
                .expect("simd matrix");
            assert_eq!(mat_simd, mat_oracle, "backend={backend:?}");
        }
    }

    #[cfg(not(miri))]
    #[test]
    fn int8_slab_parallel_thresholds_match_scalar_oracle() {
        // Exercises Rayon parallel branches: `rows >= 1024` (cosine_top_k) and `rows >= 2048 && Q >= 4` (batch_dot)
        let rows = 2050usize;
        let dim = 65usize;
        let owned_rows: Vec<Vec<i8>> = (0..rows)
            .map(|r| deterministic_i8_vec(0x4242 + r as u64, dim))
            .collect();
        let row_refs: Vec<&[i8]> = owned_rows.iter().map(Vec::as_slice).collect();
        let row_ids: Vec<u64> = (0..rows as u64).collect();
        let slab = Int8EmbeddingSlab::from_rows(&row_refs, &row_ids).expect("slab");

        let query = deterministic_i8_vec(0x9999, dim);
        let top_scalar = slab.cosine_top_k_scalar(&query, 8).unwrap();
        let top_simd = slab.cosine_top_k(&query, 8).unwrap();
        assert_eq!(top_simd.len(), 8);
        for (a, b) in top_simd.iter().zip(top_scalar.iter()) {
            assert_eq!(a.index, b.index);
            assert_eq!(a.dot, b.dot);
            assert!((a.score - b.score).abs() <= 1e-6);
        }

        let owned_q: Vec<Vec<i8>> = (0..5)
            .map(|q| deterministic_i8_vec(0x8888 + q as u64, dim))
            .collect();
        let q_refs: Vec<&[i8]> = owned_q.iter().map(Vec::as_slice).collect();
        assert_eq!(
            slab.batch_dot_argmax(&q_refs, Int8KernelBackend::detect())
                .unwrap(),
            slab.batch_dot_argmax_scalar(&q_refs).unwrap()
        );
    }

    #[cfg(not(miri))]
    #[test]
    fn norm_sq_u64_prevents_u32_overflow_at_large_dim_and_hoisted_cosine_matches_scalar() {
        // S3A-CR-09: dim = 262_144 with all -128 -> norm_sq = 262_144 * 16_384 = 4_294_967_296 > u32::MAX.
        let dim = 262_144usize;
        let v_min = vec![i8::MIN; dim];
        let v_pos = vec![1i8; dim];
        let slab = Int8EmbeddingSlab::from_rows(&[&v_min[..], &v_pos[..]], &[1, 2]).expect("slab");
        assert_eq!(slab.norm_sq_slice()[0], 4_294_967_296u64);
        assert_eq!(slab.norm_sq_slice()[1], dim as u64);

        let top = slab.cosine_top_k(&v_min, 2).expect("cosine_top_k");
        assert_eq!(top[0].row_id, 1);
        assert!(
            (top[0].score - 1.0).abs() <= 1e-5,
            "expected ~1.0 cosine score at u32-overflow dim, got {}",
            top[0].score
        );

        // Verify hoisted backend cosine_top_k_with_backend across all backends & parallel threshold (1025 rows)
        let rows = 1025usize;
        let d = 96usize;
        let owned: Vec<Vec<i8>> = (0..rows)
            .map(|i| deterministic_i8_vec(0x7777 + i as u64, d))
            .collect();
        let refs: Vec<&[i8]> = owned.iter().map(Vec::as_slice).collect();
        let ids: Vec<u64> = (0..rows as u64).collect();
        let big_slab = Int8EmbeddingSlab::from_rows(&refs, &ids).expect("big_slab");
        let q = deterministic_i8_vec(0x5555, d);
        let scalar_hits = big_slab
            .cosine_top_k_with_backend(&q, 10, Int8KernelBackend::Scalar)
            .unwrap();
        for backend in [
            Int8KernelBackend::Avx2,
            Int8KernelBackend::Avx512Vnni,
            Int8KernelBackend::NeonDotProd,
        ] {
            let hits = big_slab.cosine_top_k_with_backend(&q, 10, backend).unwrap();
            assert_eq!(hits.len(), 10);
            for (h, s) in hits.iter().zip(scalar_hits.iter()) {
                assert_eq!(h.index, s.index);
                assert_eq!(h.dot, s.dot);
                assert!((h.score - s.score).abs() <= 1e-6);
            }
        }
    }
}
