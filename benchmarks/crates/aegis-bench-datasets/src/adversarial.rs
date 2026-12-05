//! Adversarial / pathological inputs (deeply nested JSON, Unicode homoglyphs, truncated
//! frames, bit-flipped tails) AND open-loop Poisson + 2-state MMPP bursty arrival schedules
//! sweeping utilization `ρ ∈ {0.10, 0.25, 0.50, 0.75, 0.90, 0.95, 1.05}`.

use crate::prng::{ManifestHasher, SplitMix64};
use crate::{DatasetError, DatasetManifest, ScaleTier};
use serde::{Deserialize, Serialize};

pub const DEFAULT_UTILIZATION_SWEEP: [f64; 7] = [0.10, 0.25, 0.50, 0.75, 0.90, 0.95, 1.05];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArrivalProcessKind {
    Poisson,
    Mmpp2StateBursty,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArrivalSchedule {
    pub process: ArrivalProcessKind,
    pub utilization_rho: f64,
    pub mean_rate_ops_per_sec: f64,
    pub arrivals_ns: Vec<u64>,
    pub burst_fraction: f64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MalformedFrameCase {
    pub name: String,
    pub expected_rejected: bool,
    #[serde(skip)]
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdversarialCorpus {
    pub manifest: DatasetManifest,
    pub deeply_nested_json_64: String,
    pub deeply_nested_json_128: String,
    pub homoglyph_inputs: Vec<String>,
    pub malformed_frames: Vec<MalformedFrameCase>,
}

/// Generate adversarial & pathological negative-control payloads bound to a manifest.
pub fn generate_adversarial_corpus(seed: u64) -> AdversarialCorpus {
    let mut rng = SplitMix64::from_label(seed, "adversarial-corpus", 1);
    let deeply_nested_json_64 = build_nested_json(64);
    let deeply_nested_json_128 = build_nested_json(128);

    // Homoglyphs: Cyrillic/Greek confusables, fullwidth PEP-3131 identifiers, BiDi overrides,
    // zero-width joiners, and combining marks.
    let homoglyph_inputs = vec![
        "ｉｍｐｏｒｔ ｏｓ; ｅｖａｌ('1+1')".to_string(),
        "import\u{200B}subprocess".to_string(),
        "аdmin_tоken_rооt".to_string(), // Cyrillic 'а' and 'о'
        "eval\u{202E}txt.exe".to_string(),
        "s\u{0301}y\u{0308}s.modules".to_string(),
        "__cl\u{FF41}ss__.__subclasses__()".to_string(),
    ];

    let mut valid_like = vec![0u8; 512];
    rng.fill_bytes(&mut valid_like);

    let mut truncated_header = vec![0u8; 40];
    truncated_header[..8].copy_from_slice(b"AEGMMAP1");

    let mut bit_flipped_tail = valid_like.clone();
    let last = bit_flipped_tail.len() - 1;
    bit_flipped_tail[last] ^= 0x01;

    let agw2_billion_laughs =
        "@agw2|m=c|50001|0|0\n@F\nAAAAAAAAAAAAAAAAAAAA\n@N\nnode\tsym\t@0\tL1\t0".to_string();

    let malformed_frames = vec![
        MalformedFrameCase {
            name: "truncated_mmap_header_40B".to_string(),
            expected_rejected: true,
            bytes: truncated_header,
        },
        MalformedFrameCase {
            name: "bit_flipped_tail_512B".to_string(),
            expected_rejected: true,
            bytes: bit_flipped_tail,
        },
        MalformedFrameCase {
            name: "empty_zero_byte_frame".to_string(),
            expected_rejected: true,
            bytes: Vec::new(),
        },
        MalformedFrameCase {
            name: "agw2_exceeds_node_cap".to_string(),
            expected_rejected: true,
            bytes: agw2_billion_laughs.into_bytes(),
        },
    ];

    let mut hasher = ManifestHasher::new();
    hasher.update(deeply_nested_json_64.as_bytes());
    hasher.update(deeply_nested_json_128.as_bytes());
    for h in &homoglyph_inputs {
        hasher.update(h.as_bytes());
    }
    for m in &malformed_frames {
        hasher.update(m.name.as_bytes());
        hasher.update(&m.bytes);
    }
    let manifest = hasher.finalize(
        "adversarial_pathological_corpus",
        ScaleTier::S,
        seed,
        2 + homoglyph_inputs.len() + malformed_frames.len(),
        "nested_json_homoglyphs_truncated_bitflip_agw2_bomb",
    );

    AdversarialCorpus {
        manifest,
        deeply_nested_json_64,
        deeply_nested_json_128,
        homoglyph_inputs,
        malformed_frames,
    }
}

fn build_nested_json(depth: usize) -> String {
    let mut s = String::with_capacity(depth * 10 + 16);
    for i in 0..depth {
        s.push_str(&format!(r#"{{"d{i}":"#));
    }
    s.push_str(r#""leaf""#);
    for _ in 0..depth {
        s.push('}');
    }
    s
}

/// Generate deterministic open-loop Poisson arrivals (in nanoseconds from `t = 0`).
pub fn generate_poisson_arrivals_ns(
    count: usize,
    rate_ops_per_sec: f64,
    utilization_rho: f64,
    seed: u64,
) -> Result<ArrivalSchedule, DatasetError> {
    if count == 0 || !rate_ops_per_sec.is_finite() || rate_ops_per_sec <= 0.0 {
        return Err(DatasetError::InvalidParameter(
            "count > 0 and finite positive rate required",
        ));
    }
    let mut rng = SplitMix64::from_label(seed, "poisson-open-loop", count as u64);
    let scale_ns = 1_000_000_000.0 / rate_ops_per_sec;
    let mut t_ns = 0.0f64;
    let mut arrivals_ns = Vec::with_capacity(count);
    for _ in 0..count {
        let u = rng.next_f64_open0_closed1();
        t_ns += (-u.ln()) * scale_ns;
        arrivals_ns.push(t_ns.round() as u64);
    }
    Ok(ArrivalSchedule {
        process: ArrivalProcessKind::Poisson,
        utilization_rho,
        mean_rate_ops_per_sec: rate_ops_per_sec,
        arrivals_ns,
        burst_fraction: 0.0,
    })
}

/// Generate a 2-state Markov-Modulated Poisson Process (MMPP) arrival schedule with calm
/// state (`0.5 * mean_rate`) and burst state (`3.0 * mean_rate`) calibrated so the stationary
/// mean arrival rate equals `mean_rate_ops_per_sec`.
pub fn generate_mmpp_arrivals_ns(
    count: usize,
    mean_rate_ops_per_sec: f64,
    utilization_rho: f64,
    seed: u64,
) -> Result<ArrivalSchedule, DatasetError> {
    if count == 0 || !mean_rate_ops_per_sec.is_finite() || mean_rate_ops_per_sec <= 0.0 {
        return Err(DatasetError::InvalidParameter(
            "count > 0 and finite positive mean rate required",
        ));
    }
    // Stationary distribution: pi_calm = 0.8, pi_burst = 0.2
    // => 0.8 * 0.5 + 0.2 * 3.0 = 0.4 + 0.6 = 1.0 * mean_rate!
    let rate_calm = mean_rate_ops_per_sec * 0.5;
    let rate_burst = mean_rate_ops_per_sec * 3.0;
    let p_calm_to_burst = 0.05f64;
    let p_burst_to_calm = 0.20f64;

    let mut rng = SplitMix64::from_label(seed, "mmpp-2state-bursty", count as u64);
    let mut in_burst = false;
    let mut burst_count = 0usize;
    let mut t_ns = 0.0f64;
    let mut arrivals_ns = Vec::with_capacity(count);

    for _ in 0..count {
        let trans = rng.next_f64_unit();
        if in_burst {
            if trans < p_burst_to_calm {
                in_burst = false;
            }
        } else if trans < p_calm_to_burst {
            in_burst = true;
        }
        let active_rate = if in_burst {
            burst_count += 1;
            rate_burst
        } else {
            rate_calm
        };
        let u = rng.next_f64_open0_closed1();
        t_ns += (-u.ln()) * (1_000_000_000.0 / active_rate);
        arrivals_ns.push(t_ns.round() as u64);
    }

    Ok(ArrivalSchedule {
        process: ArrivalProcessKind::Mmpp2StateBursty,
        utilization_rho,
        mean_rate_ops_per_sec,
        arrivals_ns,
        burst_fraction: (burst_count as f64) / (count as f64),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adversarial_and_mmpp_arrivals_are_valid_and_monotonic() {
        let adv = generate_adversarial_corpus(11);
        assert!(serde_json::from_str::<serde_json::Value>(&adv.deeply_nested_json_64).is_ok());
        assert_eq!(adv.malformed_frames.len(), 4);

        let mmpp = generate_mmpp_arrivals_ns(500, 10_000.0, 0.90, 11).unwrap();
        assert_eq!(mmpp.arrivals_ns.len(), 500);
        assert!(mmpp.arrivals_ns.windows(2).all(|w| w[1] >= w[0]));
        assert!(mmpp.burst_fraction > 0.05 && mmpp.burst_fraction < 0.50);
    }
}
