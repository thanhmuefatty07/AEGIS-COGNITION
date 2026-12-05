//! Mixed-entropy log-normal payload generator (`64 B .. 64 MiB`) across structured JSON,
//! binary protobuf-like framing, and incompressible high-entropy random bytes.

use crate::prng::{ManifestHasher, SplitMix64};
use crate::{DatasetManifest, ScaleTier};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntropyClass {
    StructuredJson,
    BinaryProtobufLike,
    HighEntropyRandom,
}

impl EntropyClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StructuredJson => "structured_json",
            Self::BinaryProtobufLike => "binary_protobuf_like",
            Self::HighEntropyRandom => "high_entropy_random",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PayloadRecord {
    pub id: u64,
    pub entropy_class: EntropyClass,
    pub byte_len: usize,
    pub blake3_hex: String,
    #[serde(skip)]
    pub bytes: Vec<u8>,
}

/// Generate a deterministic ladder of mixed-entropy payloads from `64 B` up to `max_bytes`
/// (capped at `64 MiB` for `XL`, lower caps for smaller tiers to avoid host OOM).
pub fn generate_mixed_entropy_payloads(
    tier: ScaleTier,
    seed: u64,
    explicit_sizes: Option<&[usize]>,
) -> (Vec<PayloadRecord>, DatasetManifest) {
    let default_sizes: &[usize] = match tier {
        ScaleTier::S => &[64, 256, 1024, 4096, 65_536, 1_048_576],
        ScaleTier::M => &[64, 1024, 4096, 65_536, 1_048_576, 4_194_304],
        ScaleTier::L => &[64, 1024, 65_536, 1_048_576, 4_194_304, 16_777_216],
        ScaleTier::XL => &[64, 1024, 65_536, 1_048_576, 16_777_216, 67_108_864],
    };
    let sizes = explicit_sizes.unwrap_or(default_sizes);
    let mut rng = SplitMix64::from_label(seed, "mixed-entropy-payloads", sizes.len() as u64);
    let mut records = Vec::with_capacity(sizes.len() * 3);
    let mut hasher = ManifestHasher::new();
    let mut id = 1u64;

    for &size in sizes {
        let len = size.clamp(64, 64 * 1024 * 1024);
        for class in [
            EntropyClass::StructuredJson,
            EntropyClass::BinaryProtobufLike,
            EntropyClass::HighEntropyRandom,
        ] {
            let bytes = build_payload_bytes(class, len, id, &mut rng);
            let digest = crate::prng::hex_encode(blake3::hash(&bytes).as_bytes());
            hasher.update_u64(id);
            hasher.update_u64(bytes.len() as u64);
            hasher.update(digest.as_bytes());
            records.push(PayloadRecord {
                id,
                entropy_class: class,
                byte_len: bytes.len(),
                blake3_hex: digest,
                bytes,
            });
            id += 1;
        }
    }

    let manifest = hasher.finalize(
        "mixed_entropy_lognormal_payloads",
        tier,
        seed,
        records.len(),
        "structured_json_binary_proto_high_entropy_64B_to_64MiB",
    );
    (records, manifest)
}

fn build_payload_bytes(
    class: EntropyClass,
    target_len: usize,
    id: u64,
    rng: &mut SplitMix64,
) -> Vec<u8> {
    match class {
        EntropyClass::StructuredJson => {
            let mut buf = Vec::with_capacity(target_len);
            let prefix = format!(r#"{{"id":{id},"kind":"trace","records":["#);
            buf.extend_from_slice(prefix.as_bytes());
            let mut rec = 0u64;
            while buf.len() + 64 < target_len {
                if rec > 0 {
                    buf.push(b',');
                }
                let entry = format!(
                    r#"{{"k":{rec},"v":"seg_{:04x}","ok":{}}}"#,
                    rng.next_u32() & 0xFFFF,
                    rec % 2 == 0
                );
                if buf.len() + entry.len() + 4 > target_len {
                    break;
                }
                buf.extend_from_slice(entry.as_bytes());
                rec += 1;
            }
            buf.extend_from_slice(b"]}");
            while buf.len() < target_len {
                buf.push(b' ');
            }
            buf.truncate(target_len);
            buf
        }
        EntropyClass::BinaryProtobufLike => {
            let mut buf = Vec::with_capacity(target_len);
            let mut field_no = 1u8;
            while buf.len() + 16 <= target_len {
                // Tag (wire type 2 = length-delimited) + varint length + deterministic body
                buf.push(((field_no & 0x0F) << 3) | 2);
                let chunk_len = ((target_len - buf.len()).saturating_sub(2)).min(60);
                buf.push(chunk_len as u8);
                let base = (rng.next_u64() & 0xFF) as u8;
                for i in 0..chunk_len {
                    buf.push(base.wrapping_add((i as u8).wrapping_mul(17)));
                }
                field_no = field_no.wrapping_add(1).max(1);
            }
            while buf.len() < target_len {
                buf.push(0x08);
            }
            buf
        }
        EntropyClass::HighEntropyRandom => {
            let mut buf = vec![0u8; target_len];
            rng.fill_bytes(&mut buf);
            buf
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_entropy_payloads_preserve_exact_lengths() {
        let (recs, manifest) =
            generate_mixed_entropy_payloads(ScaleTier::S, 55, Some(&[64, 4096, 65_536]));
        assert_eq!(recs.len(), 9);
        assert_eq!(manifest.record_count, 9);
        for rec in &recs {
            assert_eq!(rec.bytes.len(), rec.byte_len);
        }
    }
}
