//! Deterministic `SplitMix64` PRNG, unbiased Lemire bounded sampling, Zipfian & log-normal
//! samplers, and dual-hash (`BLAKE3` + `SHA-256`) manifest construction.

use crate::{DATASET_MANIFEST_SCHEMA_V3, DatasetManifest, ScaleTier};
use sha2::{Digest, Sha256};

/// Deterministic 64-bit `SplitMix64` PRNG matching `aegis-bench` statistical seeding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    #[inline]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// Derive a domain-separated child PRNG from `(base_seed, label, salt)`.
    pub fn from_label(base_seed: u64, label: &str, salt: u64) -> Self {
        let mut s = base_seed ^ 0xAE61_5BEE_F00D_CAFEu64 ^ salt.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        for &b in label.as_bytes() {
            s = s.rotate_left(7) ^ u64::from(b);
            s = s.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        }
        Self::new(s)
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[inline]
    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    /// Unbiased integer in `[0, bound)` via Lemire's rejection method.
    #[inline]
    pub fn bounded_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        let s = bound as u64;
        let mut x = self.next_u64();
        let mut m = u128::from(x) * u128::from(s);
        let mut l = m as u64;
        if l < s {
            let t = s.wrapping_neg() % s;
            while l < t {
                x = self.next_u64();
                m = u128::from(x) * u128::from(s);
                l = m as u64;
            }
        }
        (m >> 64) as usize
    }

    /// Strictly positive uniform float in `(0, 1]` with 53-bit precision.
    #[inline]
    pub fn next_f64_open0_closed1(&mut self) -> f64 {
        let top53 = (self.next_u64() >> 11) + 1;
        (top53 as f64) / ((1u64 << 53) as f64)
    }

    /// Uniform float in `[0, 1)`.
    #[inline]
    pub fn next_f64_unit(&mut self) -> f64 {
        let top53 = self.next_u64() >> 11;
        (top53 as f64) / ((1u64 << 53) as f64)
    }

    /// Standard normal variate `N(0, 1)` via Box-Muller transform.
    pub fn next_normal(&mut self) -> f64 {
        let u1 = self.next_f64_open0_closed1();
        let u2 = self.next_f64_unit();
        (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
    }

    /// Log-normal sample `exp(mu + sigma * Z)` clamped into `[min_val, max_val]`.
    pub fn next_log_normal_usize(
        &mut self,
        mu: f64,
        sigma: f64,
        min_val: usize,
        max_val: usize,
    ) -> usize {
        let raw = (mu + sigma * self.next_normal()).exp();
        if !raw.is_finite() || raw <= min_val as f64 {
            min_val
        } else if raw >= max_val as f64 {
            max_val
        } else {
            raw.round() as usize
        }
    }

    /// Fill `buf` with deterministic high-entropy bytes.
    pub fn fill_bytes(&mut self, buf: &mut [u8]) {
        let mut chunks = buf.chunks_exact_mut(8);
        for chunk in &mut chunks {
            chunk.copy_from_slice(&self.next_u64().to_le_bytes());
        }
        let rem = chunks.into_remainder();
        if !rem.is_empty() {
            let tail = self.next_u64().to_le_bytes();
            rem.copy_from_slice(&tail[..rem.len()]);
        }
    }
}

/// Precomputed discrete Zipfian sampler `P(k) ∝ 1 / (k + 1)^alpha` for `k in 0..n`.
#[derive(Clone, Debug)]
pub struct ZipfSampler {
    cdf: Vec<f64>,
}

impl ZipfSampler {
    pub fn new(n: usize, alpha: f64) -> Self {
        let size = n.max(1);
        let mut cdf = Vec::with_capacity(size);
        let mut sum = 0.0f64;
        for rank in 1..=size {
            sum += 1.0 / (rank as f64).powf(alpha);
            cdf.push(sum);
        }
        let inv_total = 1.0 / sum.max(1e-12);
        for entry in &mut cdf {
            *entry *= inv_total;
        }
        if let Some(last) = cdf.last_mut() {
            *last = 1.0;
        }
        Self { cdf }
    }

    #[inline]
    pub fn sample(&self, rng: &mut SplitMix64) -> usize {
        let u = rng.next_f64_unit();
        match self.cdf.binary_search_by(|v| v.total_cmp(&u)) {
            Ok(idx) => idx,
            Err(idx) => idx.min(self.cdf.len().saturating_sub(1)),
        }
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Streaming dual-digest builder producing a [`DatasetManifest`] (`BLAKE3` + `SHA-256`).
pub struct ManifestHasher {
    blake3: blake3::Hasher,
    sha256: Sha256,
    total_bytes: u64,
}

impl Default for ManifestHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl ManifestHasher {
    pub fn new() -> Self {
        Self {
            blake3: blake3::Hasher::new(),
            sha256: Sha256::new(),
            total_bytes: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.blake3.update(data);
        self.sha256.update(data);
        self.total_bytes = self.total_bytes.saturating_add(data.len() as u64);
    }

    pub fn update_u64(&mut self, value: u64) {
        self.update(&value.to_le_bytes());
    }

    pub fn finalize(
        self,
        dataset_name: impl Into<String>,
        scale_tier: ScaleTier,
        seed: u64,
        record_count: usize,
        provenance: impl Into<String>,
    ) -> DatasetManifest {
        let b3 = self.blake3.finalize();
        let s256 = self.sha256.finalize();
        DatasetManifest {
            schema: DATASET_MANIFEST_SCHEMA_V3.to_string(),
            dataset_name: dataset_name.into(),
            scale_tier,
            seed,
            record_count,
            total_bytes: self.total_bytes,
            blake3_hex: hex_encode(b3.as_bytes()),
            sha256_hex: hex_encode(&s256),
            provenance: provenance.into(),
        }
    }
}

pub fn manifest_from_chunks<'a, I>(
    dataset_name: impl Into<String>,
    scale_tier: ScaleTier,
    seed: u64,
    record_count: usize,
    provenance: impl Into<String>,
    chunks: I,
) -> DatasetManifest
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let mut hasher = ManifestHasher::new();
    for chunk in chunks {
        hasher.update(chunk);
    }
    hasher.finalize(dataset_name, scale_tier, seed, record_count, provenance)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitmix64_and_zipf_are_deterministic_and_skewed() {
        let mut a = SplitMix64::from_label(42, "zipf-test", 1);
        let mut b = SplitMix64::from_label(42, "zipf-test", 1);
        let zipf = ZipfSampler::new(500, 1.2);
        let mut top10 = 0usize;
        for _ in 0..10_000 {
            let xa = zipf.sample(&mut a);
            let xb = zipf.sample(&mut b);
            assert_eq!(xa, xb);
            if xa < 10 {
                top10 += 1;
            }
        }
        assert!(
            top10 > 4_000,
            "Zipf alpha=1.2 must concentrate mass in head: {top10}"
        );
    }
}
