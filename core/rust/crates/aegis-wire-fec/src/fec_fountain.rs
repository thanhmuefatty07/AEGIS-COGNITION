//! Dual-regime multi-packet fountain erasure FEC (`#![no_std]` + `alloc` fallback & RFC 6330 `raptorq`).
//!
//! - Under `feature = "alloc"` (zero `std` required!): `FountainBlockCodec` implements
//!   systematic GF(256) random-linear / Cauchy fountain coding for multi-packet artifacts
//!   (`@patch:`, `@art:`, `@fold:` > 255 B), reconstructing from any `k` received packets.
//! - Under `feature = "raptorq-fec"`: `RaptorQBlockCodec` wraps the vetted `raptorq` (`Apache-2.0`)
//!   RFC 6330 crate directly for large object transfer across BLE, LoRa, DTN, and optical QR.

#![cfg(feature = "alloc")]

extern crate alloc;

use crate::error::WireError;
use crate::fec_rs::{
    detect_gf_simd_backend, gf256_inv, gf256_mul_add_slice_with, gf256_mul_slice_with,
};
use alloc::vec;
use alloc::vec::Vec;

/// One self-describing fountain packet carrying block metadata and payload symbol.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FountainSymbol {
    pub object_len: u32,
    pub symbol_size: u16,
    pub source_k: u16,
    pub esi: u32,
    pub data: Vec<u8>,
}

impl FountainSymbol {
    /// Serializes symbol with a 12-byte header:
    /// `[object_len:u32 BE | symbol_size:u16 BE | source_k:u16 BE | esi:u32 BE]`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + self.data.len());
        out.extend_from_slice(&self.object_len.to_be_bytes());
        out.extend_from_slice(&self.symbol_size.to_be_bytes());
        out.extend_from_slice(&self.source_k.to_be_bytes());
        out.extend_from_slice(&self.esi.to_be_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    /// Parses serialized fountain symbol from `raw`.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, WireError> {
        if raw.len() < 12 {
            return Err(WireError::Truncated);
        }
        let object_len = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let symbol_size = u16::from_be_bytes([raw[4], raw[5]]);
        let source_k = u16::from_be_bytes([raw[6], raw[7]]);
        let esi = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
        if symbol_size == 0 || source_k == 0 || raw.len() != 12 + usize::from(symbol_size) {
            return Err(WireError::InvalidFecParameters);
        }
        Ok(Self {
            object_len,
            symbol_size,
            source_k,
            esi,
            data: raw[12..].to_vec(),
        })
    }
}

/// Pure `no_std + alloc` systematic GF(256) fountain codec for blocks up to `k <= 128` packets.
///
/// Generates `source_k` systematic symbols (`esi < k`) plus Cauchy repair symbols
/// (`esi >= k`, `k + repair_count <= 255` guaranteed MDS).
pub struct FountainBlockCodec;

impl FountainBlockCodec {
    /// Encodes `payload` into `source_k` systematic + `repair_count` repair symbols.
    pub fn encode_with_repairs(
        payload: &[u8],
        symbol_size: usize,
        repair_count: usize,
    ) -> Result<Vec<FountainSymbol>, WireError> {
        if payload.is_empty() || symbol_size == 0 || symbol_size > u16::MAX as usize {
            return Err(WireError::InvalidFecParameters);
        }
        let k = payload.len().div_ceil(symbol_size);
        if k == 0 || k > 128 || k + repair_count > 255 {
            return Err(WireError::InvalidFecParameters);
        }

        let mut packets = Vec::with_capacity(k + repair_count);
        for idx in 0..k {
            let start = idx * symbol_size;
            let end = (start + symbol_size).min(payload.len());
            let mut blk = vec![0u8; symbol_size];
            blk[..end - start].copy_from_slice(&payload[start..end]);
            packets.push(FountainSymbol {
                object_len: payload.len() as u32,
                symbol_size: symbol_size as u16,
                source_k: k as u16,
                esi: idx as u32,
                data: blk,
            });
        }

        let backend = detect_gf_simd_backend();
        for r in 0..repair_count {
            let esi = (k + r) as u32;
            let mut repair = vec![0u8; symbol_size];
            let x_r = esi as u8;
            for (c, src_pkt) in packets[..k].iter().enumerate() {
                let coef = gf256_inv(x_r ^ (c as u8));
                gf256_mul_add_slice_with(backend, &mut repair, &src_pkt.data, coef);
            }
            packets.push(FountainSymbol {
                object_len: payload.len() as u32,
                symbol_size: symbol_size as u16,
                source_k: k as u16,
                esi,
                data: repair,
            });
        }
        Ok(packets)
    }

    /// Reconstructs exact original bytes from any `>= source_k` distinct `FountainSymbol`s.
    pub fn decode(symbols: &[FountainSymbol]) -> Result<Vec<u8>, WireError> {
        let first = symbols.first().ok_or(WireError::FecUncorrectable)?;
        let k = usize::from(first.source_k);
        let symbol_size = usize::from(first.symbol_size);
        let object_len =
            usize::try_from(first.object_len).map_err(|_| WireError::InvalidFecParameters)?;
        if k == 0 || k > 128 || symbol_size == 0 || object_len > k * symbol_size {
            return Err(WireError::InvalidFecParameters);
        }

        let mut seen_esi = [false; 255];
        let mut unique: [&FountainSymbol; 128] = [first; 128];
        let mut unique_count = 0usize;
        let mut all_systematic = true;
        for sym in symbols {
            if sym.source_k != first.source_k
                || sym.symbol_size != first.symbol_size
                || sym.object_len != first.object_len
                || sym.data.len() != symbol_size
                || sym.esi >= 255
            {
                return Err(WireError::InvalidFecParameters);
            }
            let esi = sym.esi as usize;
            if !seen_esi[esi] {
                seen_esi[esi] = true;
                if esi >= k {
                    all_systematic = false;
                }
                unique[unique_count] = sym;
                unique_count += 1;
                if unique_count == k {
                    break;
                }
            }
        }
        if unique_count < k {
            return Err(WireError::FecUncorrectable);
        }

        let total_padded = k * symbol_size;
        let mut out = vec![0u8; total_padded];

        // Fast path: all k received symbols are systematic (no matrix solve required).
        if all_systematic {
            for sym in &unique[..k] {
                let dst_start = (sym.esi as usize) * symbol_size;
                out[dst_start..dst_start + symbol_size].copy_from_slice(&sym.data);
            }
            out.truncate(object_len);
            return Ok(out);
        }

        // Solve flat contiguous k x k Cauchy/identity system over GF(2^8) in-place on `out`.
        let backend = detect_gf_simd_backend();
        let mut mat = vec![0u8; k * k];
        for (r, sym) in unique[..k].iter().enumerate() {
            let esi = sym.esi as usize;
            let row = &mut mat[r * k..(r + 1) * k];
            if esi < k {
                row[esi] = 1;
            } else {
                let x_r = esi as u8;
                for (c, cell) in row.iter_mut().enumerate() {
                    *cell = gf256_inv(x_r ^ (c as u8));
                }
            }
            out[r * symbol_size..(r + 1) * symbol_size].copy_from_slice(&sym.data);
        }

        for col in 0..k {
            let mut pivot = col;
            while pivot < k && mat[pivot * k + col] == 0 {
                pivot += 1;
            }
            if pivot == k {
                return Err(WireError::FecUncorrectable);
            }
            if pivot != col {
                let (top_m, bot_m) = mat.split_at_mut(pivot * k);
                top_m[col * k..(col + 1) * k].swap_with_slice(&mut bot_m[..k]);

                let (top_r, bot_r) = out.split_at_mut(pivot * symbol_size);
                top_r[col * symbol_size..(col + 1) * symbol_size]
                    .swap_with_slice(&mut bot_r[..symbol_size]);
            }

            let inv_p = gf256_inv(mat[col * k + col]);
            gf256_mul_slice_with(backend, &mut mat[col * k + col..(col + 1) * k], inv_p);
            gf256_mul_slice_with(
                backend,
                &mut out[col * symbol_size..(col + 1) * symbol_size],
                inv_p,
            );

            let (mat_prefix, mat_below) = mat.split_at_mut((col + 1) * k);
            let (mat_above, mat_pivot) = mat_prefix.split_at_mut(col * k);
            let (out_prefix, out_below) = out.split_at_mut((col + 1) * symbol_size);
            let (out_above, out_pivot) = out_prefix.split_at_mut(col * symbol_size);

            let pivot_mat_tail = &mat_pivot[col..k];
            for row in 0..col {
                let f = mat_above[row * k + col];
                if f != 0 {
                    gf256_mul_add_slice_with(
                        backend,
                        &mut mat_above[row * k + col..(row + 1) * k],
                        pivot_mat_tail,
                        f,
                    );
                    gf256_mul_add_slice_with(
                        backend,
                        &mut out_above[row * symbol_size..(row + 1) * symbol_size],
                        out_pivot,
                        f,
                    );
                }
            }
            let below_rows = k - col - 1;
            for r_offset in 0..below_rows {
                let f = mat_below[r_offset * k + col];
                if f != 0 {
                    gf256_mul_add_slice_with(
                        backend,
                        &mut mat_below[r_offset * k + col..(r_offset + 1) * k],
                        pivot_mat_tail,
                        f,
                    );
                    gf256_mul_add_slice_with(
                        backend,
                        &mut out_below[r_offset * symbol_size..(r_offset + 1) * symbol_size],
                        out_pivot,
                        f,
                    );
                }
            }
        }

        out.truncate(object_len);
        Ok(out)
    }
}

#[cfg(feature = "raptorq-fec")]
pub mod rfc6330 {
    //! RFC 6330 RaptorQ fountain FEC powered by the `raptorq` (`Apache-2.0`) crate.

    use super::*;
    use raptorq::{Decoder, Encoder, EncodingPacket, ObjectTransmissionInformation};

    /// Encodes `payload` into serialized RFC 6330 RaptorQ packets with `repair_packets_per_block` repairs.
    pub fn encode_raptorq(
        payload: &[u8],
        max_packet_size: u16,
        repair_packets_per_block: u32,
    ) -> Result<(ObjectTransmissionInformation, Vec<Vec<u8>>), WireError> {
        if payload.is_empty() || max_packet_size == 0 {
            return Err(WireError::InvalidFecParameters);
        }
        let encoder = Encoder::with_defaults(payload, max_packet_size);
        let config = encoder.get_config();
        let packets: Vec<Vec<u8>> = encoder
            .get_encoded_packets(repair_packets_per_block)
            .into_iter()
            .map(|pkt| pkt.serialize())
            .collect();
        Ok((config, packets))
    }

    /// Decodes a RaptorQ object from serialized packets given its `ObjectTransmissionInformation`.
    pub fn decode_raptorq(
        config: ObjectTransmissionInformation,
        serialized_packets: &[Vec<u8>],
    ) -> Result<Vec<u8>, WireError> {
        let mut decoder = Decoder::new(config);
        for raw in serialized_packets {
            let pkt = EncodingPacket::deserialize(raw);
            if let Some(recovered) = decoder.decode(pkt) {
                return Ok(recovered);
            }
        }
        Err(WireError::FecUncorrectable)
    }
}
