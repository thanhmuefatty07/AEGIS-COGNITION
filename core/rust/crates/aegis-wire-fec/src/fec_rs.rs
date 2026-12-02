//! Pure `#![no_std]` systematic GF(256) Reed-Solomon FEC (`RS(n, k)` up to 255B).
//!
//! Uses primitive polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x11D`, generator `alpha = 2`)
//! with compile-time lookup tables (zero heap allocations) and runtime-dispatched
//! split-nibble SIMD GF(256) multiply-add (`AVX2` `vpshufb` / `SSSE3` `pshufb` /
//! `ARM64 NEON` `vqtbl1q_u8`, with branchless scalar fallback).
//! Supports both:
//! - Intra-packet byte error & erasure correction (`rs_encode`, `rs_decode_in_place`):
//!   corrects `e` byte errors + `s` known erasures whenever `2*e + s <= nsym`.
//! - Inter-packet systematic MDS erasure coding (`rs_erasure_encode_shards`,
//!   `rs_erasure_reconstruct_shards`): splits `k` data shards + `m` repair shards (`k + m <= 255`)
//!   recovering exact original data from any `k` received shards.

use crate::error::WireError;

/// Maximum codeword size in GF(2^8).
pub const RS_MAX_CODEWORD_BYTES: usize = 255;
/// Maximum supported parity symbol count per codeword.
pub const RS_MAX_NSYM: usize = 128;

const GF_PRIMITIVE_POLY: u16 = 0x11D;
const PRECOMPUTED_MAX_NSYM: usize = 32;

struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
}

const fn build_gf_tables() -> GfTables {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0usize;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= GF_PRIMITIVE_POLY;
        }
        i += 1;
    }
    let mut j = 255usize;
    while j < 512 {
        exp[j] = exp[j - 255];
        j += 1;
    }
    GfTables { exp, log }
}

const GF: GfTables = build_gf_tables();

const fn build_nibble_tables() -> ([[u8; 16]; 256], [[u8; 16]; 256]) {
    let mut lo = [[0u8; 16]; 256];
    let mut hi = [[0u8; 16]; 256];
    let mut c = 1usize;
    while c < 256 {
        let mut nib = 1usize;
        while nib < 16 {
            lo[c][nib] = gf256_mul(c as u8, nib as u8);
            hi[c][nib] = gf256_mul(c as u8, (nib << 4) as u8);
            nib += 1;
        }
        c += 1;
    }
    (lo, hi)
}

const GF_NIBBLES: ([[u8; 16]; 256], [[u8; 16]; 256]) = build_nibble_tables();
const GF_NIBBLE_LO: &[[u8; 16]; 256] = &GF_NIBBLES.0;
const GF_NIBBLE_HI: &[[u8; 16]; 256] = &GF_NIBBLES.1;

const fn build_precomputed_gen_polys() -> [[u8; PRECOMPUTED_MAX_NSYM + 1]; PRECOMPUTED_MAX_NSYM + 1]
{
    let mut table = [[0u8; PRECOMPUTED_MAX_NSYM + 1]; PRECOMPUTED_MAX_NSYM + 1];
    table[0][0] = 1;
    let mut nsym = 1usize;
    while nsym <= PRECOMPUTED_MAX_NSYM {
        let alpha_i = GF.exp[nsym - 1];
        // Multiply table[nsym - 1] (len = nsym) by [1, alpha_i] -> len = nsym + 1.
        let mut j = 0usize;
        while j < nsym {
            let prev = table[nsym - 1][j];
            table[nsym][j] ^= prev;
            table[nsym][j + 1] ^= gf256_mul(prev, alpha_i);
            j += 1;
        }
        nsym += 1;
    }
    table
}

const RS_GEN_POLYS_32: [[u8; PRECOMPUTED_MAX_NSYM + 1]; PRECOMPUTED_MAX_NSYM + 1] =
    build_precomputed_gen_polys();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GfSimdBackend {
    Scalar,
    #[cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        not(miri),
        any(feature = "std", target_feature = "ssse3")
    ))]
    Ssse3,
    #[cfg(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        not(miri),
        any(feature = "std", target_feature = "avx2")
    ))]
    Avx2,
    #[cfg(all(target_arch = "aarch64", not(miri)))]
    Neon,
}

#[inline]
pub(crate) fn detect_gf_simd_backend() -> GfSimdBackend {
    #[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), not(miri)))]
    {
        #[cfg(feature = "std")]
        {
            if std::arch::is_x86_feature_detected!("avx2") {
                return GfSimdBackend::Avx2;
            }
            if std::arch::is_x86_feature_detected!("ssse3") {
                return GfSimdBackend::Ssse3;
            }
        }
        #[cfg(not(feature = "std"))]
        {
            #[cfg(target_feature = "avx2")]
            {
                return GfSimdBackend::Avx2;
            }
            #[cfg(all(not(target_feature = "avx2"), target_feature = "ssse3"))]
            {
                return GfSimdBackend::Ssse3;
            }
        }
    }
    #[cfg(all(target_arch = "aarch64", not(miri)))]
    {
        return GfSimdBackend::Neon;
    }
    #[allow(unreachable_code)]
    GfSimdBackend::Scalar
}

#[inline]
fn xor_slice_in_place(dst: &mut [u8], src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len());
    let (dst_chunks, dst_rem) = dst.as_chunks_mut::<32>();
    let (src_chunks, src_rem) = src.as_chunks::<32>();
    for (dc, sc) in dst_chunks.iter_mut().zip(src_chunks.iter()) {
        for i in 0..32 {
            dc[i] ^= sc[i];
        }
    }
    for (d, &s) in dst_rem.iter_mut().zip(src_rem.iter()) {
        *d ^= s;
    }
}

#[inline]
pub(crate) fn gf256_mul_add_slice_scalar(dst: &mut [u8], src: &[u8], coef: u8) {
    debug_assert_eq!(dst.len(), src.len());
    if coef == 0 {
        return;
    }
    if coef == 1 {
        xor_slice_in_place(dst, src);
        return;
    }
    let lo = &GF_NIBBLE_LO[coef as usize];
    let hi = &GF_NIBBLE_HI[coef as usize];
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= lo[(s & 0x0F) as usize] ^ hi[(s >> 4) as usize];
    }
}

#[inline]
pub(crate) fn gf256_mul_slice_scalar(dst: &mut [u8], coef: u8) {
    if coef == 1 {
        return;
    }
    if coef == 0 {
        dst.fill(0);
        return;
    }
    let lo = &GF_NIBBLE_LO[coef as usize];
    let hi = &GF_NIBBLE_HI[coef as usize];
    for d in dst.iter_mut() {
        let s = *d;
        *d = lo[(s & 0x0F) as usize] ^ hi[(s >> 4) as usize];
    }
}

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    not(miri),
    any(feature = "std", target_feature = "ssse3")
))]
#[target_feature(enable = "ssse3")]
unsafe fn gf256_mul_add_slice_ssse3(dst: &mut [u8], src: &[u8], coef: u8) {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;

    let lo = &GF_NIBBLE_LO[coef as usize];
    let hi = &GF_NIBBLE_HI[coef as usize];
    // SAFETY: `lo` and `hi` are 16-byte arrays valid for unaligned 128-bit loads.
    let lo_tbl = unsafe { _mm_loadu_si128(lo.as_ptr().cast()) };
    let hi_tbl = unsafe { _mm_loadu_si128(hi.as_ptr().cast()) };
    let mask = _mm_set1_epi8(0x0F);

    let (dst_chunks, dst_rem) = dst.as_chunks_mut::<16>();
    let (src_chunks, src_rem) = src.as_chunks::<16>();
    for (dc, sc) in dst_chunks.iter_mut().zip(src_chunks.iter()) {
        // SAFETY: `dc` and `sc` are exact 16-byte slices from `as_chunks`.
        unsafe {
            let v = _mm_loadu_si128(sc.as_ptr().cast());
            let lo_nib = _mm_and_si128(v, mask);
            let hi_nib = _mm_and_si128(_mm_srli_epi16(v, 4), mask);
            let prod = _mm_xor_si128(
                _mm_shuffle_epi8(lo_tbl, lo_nib),
                _mm_shuffle_epi8(hi_tbl, hi_nib),
            );
            let cur = _mm_loadu_si128(dc.as_ptr().cast());
            _mm_storeu_si128(dc.as_mut_ptr().cast(), _mm_xor_si128(cur, prod));
        }
    }
    for (d, &s) in dst_rem.iter_mut().zip(src_rem.iter()) {
        *d ^= lo[(s & 0x0F) as usize] ^ hi[(s >> 4) as usize];
    }
}

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    not(miri),
    any(feature = "std", target_feature = "avx2")
))]
#[target_feature(enable = "avx2")]
unsafe fn gf256_mul_add_slice_avx2(dst: &mut [u8], src: &[u8], coef: u8) {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;

    let lo = &GF_NIBBLE_LO[coef as usize];
    let hi = &GF_NIBBLE_HI[coef as usize];
    // SAFETY: `lo` and `hi` are 16-byte arrays valid for unaligned 128-bit loads.
    let lo_128 = unsafe { _mm_loadu_si128(lo.as_ptr().cast()) };
    let hi_128 = unsafe { _mm_loadu_si128(hi.as_ptr().cast()) };
    let lo_tbl = _mm256_broadcastsi128_si256(lo_128);
    let hi_tbl = _mm256_broadcastsi128_si256(hi_128);
    let mask = _mm256_set1_epi8(0x0F);

    let (dst_chunks, dst_rem) = dst.as_chunks_mut::<32>();
    let (src_chunks, src_rem) = src.as_chunks::<32>();
    for (dc, sc) in dst_chunks.iter_mut().zip(src_chunks.iter()) {
        // SAFETY: `dc` and `sc` are exact 32-byte slices from `as_chunks`.
        unsafe {
            let v = _mm256_loadu_si256(sc.as_ptr().cast());
            let lo_nib = _mm256_and_si256(v, mask);
            let hi_nib = _mm256_and_si256(_mm256_srli_epi16(v, 4), mask);
            let prod = _mm256_xor_si256(
                _mm256_shuffle_epi8(lo_tbl, lo_nib),
                _mm256_shuffle_epi8(hi_tbl, hi_nib),
            );
            let cur = _mm256_loadu_si256(dc.as_ptr().cast());
            _mm256_storeu_si256(dc.as_mut_ptr().cast(), _mm256_xor_si256(cur, prod));
        }
    }
    if dst_rem.len() >= 16 {
        // SAFETY: AVX2 implies SSSE3.
        unsafe {
            gf256_mul_add_slice_ssse3(dst_rem, src_rem, coef);
        }
    } else {
        for (d, &s) in dst_rem.iter_mut().zip(src_rem.iter()) {
            *d ^= lo[(s & 0x0F) as usize] ^ hi[(s >> 4) as usize];
        }
    }
}

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    not(miri),
    any(feature = "std", target_feature = "ssse3")
))]
#[target_feature(enable = "ssse3")]
unsafe fn gf256_mul_slice_ssse3(dst: &mut [u8], coef: u8) {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;

    let lo = &GF_NIBBLE_LO[coef as usize];
    let hi = &GF_NIBBLE_HI[coef as usize];
    // SAFETY: `lo` and `hi` are 16-byte arrays.
    let lo_tbl = unsafe { _mm_loadu_si128(lo.as_ptr().cast()) };
    let hi_tbl = unsafe { _mm_loadu_si128(hi.as_ptr().cast()) };
    let mask = _mm_set1_epi8(0x0F);

    let (dst_chunks, dst_rem) = dst.as_chunks_mut::<16>();
    for dc in dst_chunks.iter_mut() {
        // SAFETY: `dc` is an exact 16-byte slice.
        unsafe {
            let v = _mm_loadu_si128(dc.as_ptr().cast());
            let lo_nib = _mm_and_si128(v, mask);
            let hi_nib = _mm_and_si128(_mm_srli_epi16(v, 4), mask);
            let prod = _mm_xor_si128(
                _mm_shuffle_epi8(lo_tbl, lo_nib),
                _mm_shuffle_epi8(hi_tbl, hi_nib),
            );
            _mm_storeu_si128(dc.as_mut_ptr().cast(), prod);
        }
    }
    for d in dst_rem.iter_mut() {
        let s = *d;
        *d = lo[(s & 0x0F) as usize] ^ hi[(s >> 4) as usize];
    }
}

#[cfg(all(
    any(target_arch = "x86", target_arch = "x86_64"),
    not(miri),
    any(feature = "std", target_feature = "avx2")
))]
#[target_feature(enable = "avx2")]
unsafe fn gf256_mul_slice_avx2(dst: &mut [u8], coef: u8) {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::*;

    let lo = &GF_NIBBLE_LO[coef as usize];
    let hi = &GF_NIBBLE_HI[coef as usize];
    // SAFETY: `lo` and `hi` are 16-byte arrays.
    let lo_128 = unsafe { _mm_loadu_si128(lo.as_ptr().cast()) };
    let hi_128 = unsafe { _mm_loadu_si128(hi.as_ptr().cast()) };
    let lo_tbl = _mm256_broadcastsi128_si256(lo_128);
    let hi_tbl = _mm256_broadcastsi128_si256(hi_128);
    let mask = _mm256_set1_epi8(0x0F);

    let (dst_chunks, dst_rem) = dst.as_chunks_mut::<32>();
    for dc in dst_chunks.iter_mut() {
        // SAFETY: `dc` is an exact 32-byte slice.
        unsafe {
            let v = _mm256_loadu_si256(dc.as_ptr().cast());
            let lo_nib = _mm256_and_si256(v, mask);
            let hi_nib = _mm256_and_si256(_mm256_srli_epi16(v, 4), mask);
            let prod = _mm256_xor_si256(
                _mm256_shuffle_epi8(lo_tbl, lo_nib),
                _mm256_shuffle_epi8(hi_tbl, hi_nib),
            );
            _mm256_storeu_si256(dc.as_mut_ptr().cast(), prod);
        }
    }
    if dst_rem.len() >= 16 {
        // SAFETY: AVX2 implies SSSE3.
        unsafe {
            gf256_mul_slice_ssse3(dst_rem, coef);
        }
    } else {
        for d in dst_rem.iter_mut() {
            let s = *d;
            *d = lo[(s & 0x0F) as usize] ^ hi[(s >> 4) as usize];
        }
    }
}

#[cfg(all(target_arch = "aarch64", not(miri)))]
unsafe fn gf256_mul_add_slice_neon(dst: &mut [u8], src: &[u8], coef: u8) {
    use core::arch::aarch64::*;

    let lo = &GF_NIBBLE_LO[coef as usize];
    let hi = &GF_NIBBLE_HI[coef as usize];
    // SAFETY: NEON is mandatory on aarch64 and `lo`/`hi` are 16-byte arrays.
    let lo_tbl = unsafe { vld1q_u8(lo.as_ptr()) };
    let hi_tbl = unsafe { vld1q_u8(hi.as_ptr()) };
    let mask = unsafe { vdupq_n_u8(0x0F) };

    let (dst_chunks, dst_rem) = dst.as_chunks_mut::<16>();
    let (src_chunks, src_rem) = src.as_chunks::<16>();
    for (dc, sc) in dst_chunks.iter_mut().zip(src_chunks.iter()) {
        // SAFETY: `dc` and `sc` are exact 16-byte slices.
        unsafe {
            let v = vld1q_u8(sc.as_ptr());
            let lo_nib = vandq_u8(v, mask);
            let hi_nib = vshrq_n_u8::<4>(v);
            let prod = veorq_u8(vqtbl1q_u8(lo_tbl, lo_nib), vqtbl1q_u8(hi_tbl, hi_nib));
            let cur = vld1q_u8(dc.as_ptr());
            vst1q_u8(dc.as_mut_ptr(), veorq_u8(cur, prod));
        }
    }
    for (d, &s) in dst_rem.iter_mut().zip(src_rem.iter()) {
        *d ^= lo[(s & 0x0F) as usize] ^ hi[(s >> 4) as usize];
    }
}

#[cfg(all(target_arch = "aarch64", not(miri)))]
unsafe fn gf256_mul_slice_neon(dst: &mut [u8], coef: u8) {
    use core::arch::aarch64::*;

    let lo = &GF_NIBBLE_LO[coef as usize];
    let hi = &GF_NIBBLE_HI[coef as usize];
    // SAFETY: NEON is mandatory on aarch64 and `lo`/`hi` are 16-byte arrays.
    let lo_tbl = unsafe { vld1q_u8(lo.as_ptr()) };
    let hi_tbl = unsafe { vld1q_u8(hi.as_ptr()) };
    let mask = unsafe { vdupq_n_u8(0x0F) };

    let (dst_chunks, dst_rem) = dst.as_chunks_mut::<16>();
    for dc in dst_chunks.iter_mut() {
        // SAFETY: `dc` is an exact 16-byte slice.
        unsafe {
            let v = vld1q_u8(dc.as_ptr());
            let lo_nib = vandq_u8(v, mask);
            let hi_nib = vshrq_n_u8::<4>(v);
            let prod = veorq_u8(vqtbl1q_u8(lo_tbl, lo_nib), vqtbl1q_u8(hi_tbl, hi_nib));
            vst1q_u8(dc.as_mut_ptr(), prod);
        }
    }
    for d in dst_rem.iter_mut() {
        let s = *d;
        *d = lo[(s & 0x0F) as usize] ^ hi[(s >> 4) as usize];
    }
}

#[inline]
pub(crate) fn gf256_mul_add_slice_with(
    backend: GfSimdBackend,
    dst: &mut [u8],
    src: &[u8],
    coef: u8,
) {
    debug_assert_eq!(dst.len(), src.len());
    if coef == 0 || dst.is_empty() {
        return;
    }
    if coef == 1 {
        xor_slice_in_place(dst, src);
        return;
    }
    match backend {
        #[cfg(all(
            any(target_arch = "x86", target_arch = "x86_64"),
            not(miri),
            any(feature = "std", target_feature = "avx2")
        ))]
        GfSimdBackend::Avx2 if dst.len() >= 32 => {
            // SAFETY: `backend == Avx2` was established by runtime/compile-time feature check.
            unsafe { gf256_mul_add_slice_avx2(dst, src, coef) }
        }
        #[cfg(all(
            any(target_arch = "x86", target_arch = "x86_64"),
            not(miri),
            any(feature = "std", target_feature = "avx2")
        ))]
        GfSimdBackend::Avx2 if dst.len() >= 16 => {
            // SAFETY: AVX2 implies SSSE3; feature verified by `detect_gf_simd_backend`.
            unsafe { gf256_mul_add_slice_ssse3(dst, src, coef) }
        }
        #[cfg(all(
            any(target_arch = "x86", target_arch = "x86_64"),
            not(miri),
            any(feature = "std", target_feature = "ssse3")
        ))]
        GfSimdBackend::Ssse3 if dst.len() >= 16 => {
            // SAFETY: SSSE3 feature verified by `detect_gf_simd_backend`.
            unsafe { gf256_mul_add_slice_ssse3(dst, src, coef) }
        }
        #[cfg(all(target_arch = "aarch64", not(miri)))]
        GfSimdBackend::Neon if dst.len() >= 16 => {
            // SAFETY: NEON is baseline on aarch64.
            unsafe { gf256_mul_add_slice_neon(dst, src, coef) }
        }
        _ => gf256_mul_add_slice_scalar(dst, src, coef),
    }
}

#[inline]
pub(crate) fn gf256_mul_slice_with(backend: GfSimdBackend, dst: &mut [u8], coef: u8) {
    if coef == 1 || dst.is_empty() {
        return;
    }
    if coef == 0 {
        dst.fill(0);
        return;
    }
    match backend {
        #[cfg(all(
            any(target_arch = "x86", target_arch = "x86_64"),
            not(miri),
            any(feature = "std", target_feature = "avx2")
        ))]
        GfSimdBackend::Avx2 if dst.len() >= 32 => {
            // SAFETY: `backend == Avx2` was established by runtime/compile-time feature check.
            unsafe { gf256_mul_slice_avx2(dst, coef) }
        }
        #[cfg(all(
            any(target_arch = "x86", target_arch = "x86_64"),
            not(miri),
            any(feature = "std", target_feature = "avx2")
        ))]
        GfSimdBackend::Avx2 if dst.len() >= 16 => {
            // SAFETY: AVX2 implies SSSE3; feature verified by `detect_gf_simd_backend`.
            unsafe { gf256_mul_slice_ssse3(dst, coef) }
        }
        #[cfg(all(
            any(target_arch = "x86", target_arch = "x86_64"),
            not(miri),
            any(feature = "std", target_feature = "ssse3")
        ))]
        GfSimdBackend::Ssse3 if dst.len() >= 16 => {
            // SAFETY: SSSE3 feature verified by `detect_gf_simd_backend`.
            unsafe { gf256_mul_slice_ssse3(dst, coef) }
        }
        #[cfg(all(target_arch = "aarch64", not(miri)))]
        GfSimdBackend::Neon if dst.len() >= 16 => {
            // SAFETY: NEON is baseline on aarch64.
            unsafe { gf256_mul_slice_neon(dst, coef) }
        }
        _ => gf256_mul_slice_scalar(dst, coef),
    }
}

/// Multiplies two elements in GF(2^8).
#[inline]
pub const fn gf256_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF.exp[GF.log[a as usize] as usize + GF.log[b as usize] as usize]
    }
}

/// Divides `a` by `b` in GF(2^8). Panics if `b == 0`.
#[inline]
pub const fn gf256_div(a: u8, b: u8) -> u8 {
    assert!(b != 0, "division by zero in GF(256)");
    if a == 0 {
        0
    } else {
        GF.exp[(GF.log[a as usize] as usize + 255 - GF.log[b as usize] as usize) % 255]
    }
}

/// Raises `a` to integer power `power` in GF(2^8).
#[inline]
pub const fn gf256_pow(a: u8, power: usize) -> u8 {
    if power == 0 {
        1
    } else if a == 0 {
        0
    } else {
        GF.exp[(GF.log[a as usize] as usize * (power % 255)) % 255]
    }
}

/// Multiplicative inverse in GF(2^8). Panics if `a == 0`.
#[inline]
pub const fn gf256_inv(a: u8) -> u8 {
    assert!(a != 0, "multiplicative inverse of zero in GF(256)");
    GF.exp[255 - GF.log[a as usize] as usize]
}

fn poly_mul(p: &[u8], q: &[u8], out: &mut [u8]) -> usize {
    let out_len = p.len() + q.len() - 1;
    out[..out_len].fill(0);
    for (i, &pi) in p.iter().enumerate() {
        if pi == 0 {
            continue;
        }
        let lo = &GF_NIBBLE_LO[pi as usize];
        let hi = &GF_NIBBLE_HI[pi as usize];
        for (dst, &qj) in out[i..i + q.len()].iter_mut().zip(q.iter()) {
            *dst ^= lo[(qj & 0x0F) as usize] ^ hi[(qj >> 4) as usize];
        }
    }
    out_len
}

#[inline]
fn poly_eval_asc(poly: &[u8], x: u8) -> u8 {
    // Evaluate sum_{j} poly[j] * x^j via Horner from highest degree (branchless nibble mul).
    if x == 1 {
        return poly.iter().fold(0u8, |acc, &c| acc ^ c);
    }
    let lo = &GF_NIBBLE_LO[x as usize];
    let hi = &GF_NIBBLE_HI[x as usize];
    let mut y = 0u8;
    for &c in poly.iter().rev() {
        y = (lo[(y & 0x0F) as usize] ^ hi[(y >> 4) as usize]) ^ c;
    }
    y
}

#[inline]
fn poly_eval_desc(poly: &[u8], x: u8) -> u8 {
    if x == 1 {
        return poly.iter().fold(0u8, |acc, &c| acc ^ c);
    }
    let lo = &GF_NIBBLE_LO[x as usize];
    let hi = &GF_NIBBLE_HI[x as usize];
    let mut y = 0u8;
    for &c in poly {
        y = (lo[(y & 0x0F) as usize] ^ hi[(y >> 4) as usize]) ^ c;
    }
    y
}

#[cold]
fn rs_generator_poly_large(nsym: usize, gen_out: &mut [u8; RS_MAX_NSYM + 1]) -> usize {
    // Start from the precomputed degree-32 polynomial instead of degree 0.
    gen_out[..=PRECOMPUTED_MAX_NSYM].copy_from_slice(&RS_GEN_POLYS_32[PRECOMPUTED_MAX_NSYM]);
    let mut cur_len = PRECOMPUTED_MAX_NSYM + 1;
    let mut tmp = [0u8; RS_MAX_NSYM + 1];
    for &root in &GF.exp[PRECOMPUTED_MAX_NSYM..nsym] {
        let factor = [1u8, root];
        let next_len = poly_mul(&gen_out[..cur_len], &factor, &mut tmp);
        gen_out[..next_len].copy_from_slice(&tmp[..next_len]);
        cur_len = next_len;
    }
    cur_len
}

#[cold]
#[inline(never)]
const fn err_invalid_fec_params() -> WireError {
    WireError::InvalidFecParameters
}

#[cold]
#[inline(never)]
const fn err_uncorrectable() -> WireError {
    WireError::FecUncorrectable
}

/// Encodes `msg` into `out` (`msg.len() + nsym <= 255`), producing `[msg | parity]`.
pub fn rs_encode(msg: &[u8], nsym: usize, out: &mut [u8]) -> Result<usize, WireError> {
    if nsym == 0 || nsym > RS_MAX_NSYM || msg.is_empty() || msg.len() + nsym > RS_MAX_CODEWORD_BYTES
    {
        return Err(err_invalid_fec_params());
    }
    let total = msg.len() + nsym;
    if out.len() < total {
        return Err(WireError::BufferTooSmall);
    }

    let mut gen_buf = [0u8; RS_MAX_NSYM + 1];
    let gen_tail: &[u8] = if nsym <= PRECOMPUTED_MAX_NSYM {
        &RS_GEN_POLYS_32[nsym][1..=nsym]
    } else {
        let gen_len = rs_generator_poly_large(nsym, &mut gen_buf);
        &gen_buf[1..gen_len]
    };

    let backend = detect_gf_simd_backend();
    let mut rem = [0u8; RS_MAX_NSYM];
    let rem_slice = &mut rem[..nsym];
    for &b in msg {
        let feedback = b ^ rem_slice[0];
        rem_slice.copy_within(1..nsym, 0);
        rem_slice[nsym - 1] = 0;
        if feedback != 0 {
            gf256_mul_add_slice_with(backend, rem_slice, gen_tail, feedback);
        }
    }

    out[..msg.len()].copy_from_slice(msg);
    out[msg.len()..total].copy_from_slice(rem_slice);
    Ok(total)
}

/// Decodes and repairs an `RS(n, k)` codeword in place (`n = cw.len() <= 255`).
///
/// `erasures` lists known 0-based erased byte indices inside `0..cw.len()`.
/// Returns the total number of repaired symbols (errored + erased).
pub fn rs_decode_in_place(
    cw: &mut [u8],
    nsym: usize,
    erasures: &[usize],
) -> Result<usize, WireError> {
    let n = cw.len();
    if nsym == 0 || nsym > RS_MAX_NSYM || n <= nsym || n > RS_MAX_CODEWORD_BYTES {
        return Err(err_invalid_fec_params());
    }
    if erasures.len() > nsym {
        return Err(err_uncorrectable());
    }

    // Validate erasure indices and deduplicate cleanly in fixed stack bitmap.
    let mut seen_erasure = [false; RS_MAX_CODEWORD_BYTES];
    let mut unique_erasures = [0usize; RS_MAX_NSYM];
    let mut e_count = 0usize;
    for &pos in erasures {
        if pos >= n {
            return Err(err_invalid_fec_params());
        }
        if !seen_erasure[pos] {
            seen_erasure[pos] = true;
            unique_erasures[e_count] = pos;
            e_count += 1;
        }
    }

    // Zero erased positions before syndrome calculation so any garbage in erased slots cannot poison S_j.
    for &pos in &unique_erasures[..e_count] {
        cw[pos] = 0;
    }

    let mut synd = [0u8; RS_MAX_NSYM];
    let mut synd_or = 0u8;
    for (j, slot) in synd[..nsym].iter_mut().enumerate() {
        let val = poly_eval_desc(cw, GF.exp[j]);
        *slot = val;
        synd_or |= val;
    }
    if synd_or == 0 {
        return Ok(0);
    }

    let backend = detect_gf_simd_backend();

    // Build ascending erasure locator polynomial: prod (1 + X_p * z) where X_p = 2^(n - 1 - pos).
    let mut erase_loc = [0u8; RS_MAX_NSYM + 2];
    erase_loc[0] = 1;
    let mut erase_loc_len = 1usize;
    let mut tmp = [0u8; RS_MAX_NSYM + 2];
    for &pos in &unique_erasures[..e_count] {
        let x_p = GF.exp[n - 1 - pos];
        let factor = [1u8, x_p];
        let next_len = poly_mul(&erase_loc[..erase_loc_len], &factor, &mut tmp);
        erase_loc[..next_len].copy_from_slice(&tmp[..next_len]);
        erase_loc_len = next_len;
    }

    // Unified Berlekamp-Massey initialized with erasure locator.
    let mut err_loc = [0u8; RS_MAX_NSYM + 2];
    let mut old_loc = [0u8; RS_MAX_NSYM + 2];
    err_loc[..erase_loc_len].copy_from_slice(&erase_loc[..erase_loc_len]);
    old_loc[..erase_loc_len].copy_from_slice(&erase_loc[..erase_loc_len]);
    let mut err_loc_len = erase_loc_len;
    let mut old_loc_len = erase_loc_len;
    let mut l: usize = 0;

    for i in 0..(nsym - e_count) {
        let k = i + e_count;
        let mut delta = synd[k];
        let j_max = err_loc_len.min(k + 1);
        for j in 1..j_max {
            let coef = err_loc[j];
            if coef != 0 {
                let s = synd[k - j];
                delta ^= GF_NIBBLE_LO[coef as usize][(s & 0x0F) as usize]
                    ^ GF_NIBBLE_HI[coef as usize][(s >> 4) as usize];
            }
        }
        // Shift old_loc *= z
        if old_loc_len + 1 > old_loc.len() {
            return Err(err_uncorrectable());
        }
        old_loc.copy_within(0..old_loc_len, 1);
        old_loc[0] = 0;
        old_loc_len += 1;

        if delta != 0 {
            let mut t = [0u8; RS_MAX_NSYM + 2];
            let t_len = err_loc_len.max(old_loc_len);
            t[..err_loc_len].copy_from_slice(&err_loc[..err_loc_len]);
            gf256_mul_add_slice_with(
                backend,
                &mut t[..old_loc_len],
                &old_loc[..old_loc_len],
                delta,
            );
            if 2 * l <= i {
                l = i + 1 - l;
                let inv_delta = gf256_inv(delta);
                old_loc[..err_loc_len].copy_from_slice(&err_loc[..err_loc_len]);
                gf256_mul_slice_with(backend, &mut old_loc[..err_loc_len], inv_delta);
                old_loc_len = err_loc_len;
            }
            err_loc[..t_len].copy_from_slice(&t[..t_len]);
            err_loc_len = t_len;
        }
    }

    // Trim trailing zero coefficients on err_loc.
    while err_loc_len > 1 && err_loc[err_loc_len - 1] == 0 {
        err_loc_len -= 1;
    }
    let total_deg = err_loc_len - 1;
    if total_deg < e_count {
        return Err(err_uncorrectable());
    }
    let err_count = total_deg - e_count;
    if 2 * err_count + e_count > nsym {
        return Err(err_uncorrectable());
    }

    // Chien search across positions p = 0..n where z_p = X_p^-1 = 2^(-(n - 1 - p)) = GF.exp[255 - power].
    let mut err_pos = [0usize; RS_MAX_NSYM];
    let mut found = 0usize;
    let err_loc_slice = &err_loc[..err_loc_len];
    for p in 0..n {
        let power = n - 1 - p;
        let z_p = GF.exp[255 - power];
        if poly_eval_asc(err_loc_slice, z_p) == 0 {
            if found >= RS_MAX_NSYM {
                return Err(err_uncorrectable());
            }
            err_pos[found] = p;
            found += 1;
            if found == total_deg {
                break;
            }
        }
    }
    if found != total_deg {
        return Err(err_uncorrectable());
    }

    // Compute Omega(z) = (S(z) * Lambda(z)) mod z^nsym
    let mut omega = [0u8; RS_MAX_NSYM];
    for (j, &coef) in err_loc_slice.iter().enumerate() {
        if coef != 0 && j < nsym {
            let len = nsym - j;
            gf256_mul_add_slice_with(backend, &mut omega[j..nsym], &synd[..len], coef);
        }
    }

    // Forney evaluation at each located root z_p = X_p^-1:
    // magnitude = Omega(z_p) / (z_p * Lambda'(z_p))
    // In GF(2^m), z * Lambda'(z) = sum_{j odd} Lambda[j] * z^j.
    let mut fixed = 0usize;
    for &p in &err_pos[..found] {
        let power = n - 1 - p;
        let z_p = GF.exp[255 - power];
        let num = poly_eval_asc(&omega[..nsym], z_p);
        let mut denom = 0u8;
        let mut z_pow = z_p;
        let z_sq = GF_NIBBLE_LO[z_p as usize][(z_p & 0x0F) as usize]
            ^ GF_NIBBLE_HI[z_p as usize][(z_p >> 4) as usize];
        let z_sq_lo = &GF_NIBBLE_LO[z_sq as usize];
        let z_sq_hi = &GF_NIBBLE_HI[z_sq as usize];
        let mut j = 1usize;
        while j < err_loc_len {
            let coef = err_loc[j];
            if coef != 0 {
                denom ^= GF_NIBBLE_LO[coef as usize][(z_pow & 0x0F) as usize]
                    ^ GF_NIBBLE_HI[coef as usize][(z_pow >> 4) as usize];
            }
            z_pow = z_sq_lo[(z_pow & 0x0F) as usize] ^ z_sq_hi[(z_pow >> 4) as usize];
            j += 2;
        }
        if denom == 0 {
            return Err(err_uncorrectable());
        }
        let mag = gf256_div(num, denom);
        if mag != 0 {
            cw[p] ^= mag;
            fixed += 1;
        }
    }

    // Final fail-closed syndrome verification: all syndromes must vanish after repair.
    for &root in &GF.exp[..nsym] {
        if poly_eval_desc(cw, root) != 0 {
            return Err(err_uncorrectable());
        }
    }

    Ok(fixed.max(e_count))
}

/// Generates `parity_shards` systematic GF(256) MDS erasure parity shards from `data_shards`
/// (`k = data_shards.len()`, `m = parity_shards.len()`, `k + m <= 255`, equal shard length).
///
/// Uses a Cauchy matrix `C[r][c] = 1 / ((k + r) ^ c)` over GF(2^8), which is guaranteed
/// invertible for every `k x k` submatrix when `k + m <= 255`.
pub fn rs_erasure_encode_shards(
    data_shards: &[&[u8]],
    parity_shards: &mut [&mut [u8]],
) -> Result<(), WireError> {
    let k = data_shards.len();
    let m = parity_shards.len();
    if k == 0 || m == 0 || k + m > 255 {
        return Err(err_invalid_fec_params());
    }
    let shard_len = data_shards[0].len();
    if shard_len == 0 {
        return Err(err_invalid_fec_params());
    }
    if data_shards.iter().any(|s| s.len() != shard_len)
        || parity_shards.iter().any(|s| s.len() != shard_len)
    {
        return Err(err_invalid_fec_params());
    }

    let backend = detect_gf_simd_backend();
    for (r, parity) in parity_shards.iter_mut().enumerate() {
        parity.fill(0);
        let x_r = (k + r) as u8;
        for (c, data) in data_shards.iter().enumerate() {
            let coef = gf256_inv(x_r ^ (c as u8));
            gf256_mul_add_slice_with(backend, parity, data, coef);
        }
    }
    Ok(())
}

/// Reconstructs all `k` original data shards from any `>= k` present shards
/// (indexed `0..k+m`, where `0..k` are systematic data shards and `k..k+m` are parity shards).
///
/// `shards[i]` is `Some(&[u8])` if received or `None` if erased.
/// Recovered data shards are written into `out_data[0..k]`.
pub fn rs_erasure_reconstruct_shards(
    k: usize,
    m: usize,
    shards: &[Option<&[u8]>],
    out_data: &mut [&mut [u8]],
) -> Result<(), WireError> {
    if k == 0 || m == 0 || k + m > 255 || shards.len() != k + m || out_data.len() != k {
        return Err(err_invalid_fec_params());
    }
    let shard_len = out_data[0].len();
    if shard_len == 0 || out_data.iter().any(|s| s.len() != shard_len) {
        return Err(err_invalid_fec_params());
    }

    // Collect first `k` valid received shard indices.
    let mut avail = [0usize; 255];
    let mut count = 0usize;
    for (idx, maybe_shard) in shards.iter().enumerate() {
        if let Some(bytes) = maybe_shard {
            if bytes.len() != shard_len {
                return Err(err_invalid_fec_params());
            }
            if count < k {
                avail[count] = idx;
                count += 1;
            }
        }
    }
    if count < k {
        return Err(err_uncorrectable());
    }

    // Fast path: all k systematic data shards present.
    if avail[..k].iter().all(|&idx| idx < k) {
        for (c, dst) in out_data.iter_mut().enumerate() {
            dst.copy_from_slice(shards[c].expect("systematic present"));
        }
        return Ok(());
    }

    // Build k x k encoding matrix M where row i corresponds to shard index `avail[i]`,
    // and invert M in place via Gauss-Jordan over GF(2^8) using fixed stack buffers.
    // Max k supported on stack without alloc: 64 shards (16 KiB+ payload at 255B/shard).
    if k > 64 {
        return Err(err_invalid_fec_params());
    }
    let backend = detect_gf_simd_backend();
    let mut mat = [[0u8; 64]; 64];
    let mut inv = [[0u8; 64]; 64];
    for r in 0..k {
        let shard_idx = avail[r];
        inv[r][r] = 1;
        if shard_idx < k {
            mat[r][shard_idx] = 1;
        } else {
            let x_r = shard_idx as u8;
            for (c, cell) in mat[r].iter_mut().enumerate().take(k) {
                *cell = gf256_inv(x_r ^ (c as u8));
            }
        }
    }

    for col in 0..k {
        let mut pivot_row = col;
        while pivot_row < k && mat[pivot_row][col] == 0 {
            pivot_row += 1;
        }
        if pivot_row == k {
            return Err(err_uncorrectable());
        }
        if pivot_row != col {
            mat.swap(col, pivot_row);
            inv.swap(col, pivot_row);
        }
        let inv_pivot = gf256_inv(mat[col][col]);
        gf256_mul_slice_with(backend, &mut mat[col][col..k], inv_pivot);
        gf256_mul_slice_with(backend, &mut inv[col][..k], inv_pivot);

        let pivot_mat = mat[col];
        let pivot_inv = inv[col];
        for row in 0..k {
            if row == col {
                continue;
            }
            let factor = mat[row][col];
            if factor != 0 {
                gf256_mul_add_slice_with(
                    backend,
                    &mut mat[row][col..k],
                    &pivot_mat[col..k],
                    factor,
                );
                gf256_mul_add_slice_with(backend, &mut inv[row][..k], &pivot_inv[..k], factor);
            }
        }
    }

    for (c, dst) in out_data.iter_mut().enumerate() {
        // If systematic shard c itself was received, direct copy beats linear combination!
        if let Some(direct) = shards[c] {
            dst.copy_from_slice(direct);
            continue;
        }
        dst.fill(0);
        for (r, &shard_idx) in avail[..k].iter().enumerate() {
            let coef = inv[c][r];
            if coef == 0 {
                continue;
            }
            let src = shards[shard_idx].expect("checked");
            gf256_mul_add_slice_with(backend, dst, src, coef);
        }
    }

    Ok(())
}
