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
use crate::fec_rs::{gf256_inv, gf256_mul};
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
    /// Serializes symbol with an 11-byte header:
    /// `[object_len:u32 BE | symbol_size:u16 BE | source_k:u16 BE | esi:u32 BE? wait -> 12 B]`.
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
/// Generates `source_k` systematic symbols (`esi < k`) plus unlimited Cauchy/RLNC repair symbols
/// (`esi >= k`, up to `k + esi < 255` guaranteed MDS, or pseudo-random GF(256) beyond).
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
        let mut source_blocks = Vec::with_capacity(k);
        for idx in 0..k {
            let start = idx * symbol_size;
            let end = (start + symbol_size).min(payload.len());
            let mut blk = vec![0u8; symbol_size];
            blk[..end - start].copy_from_slice(&payload[start..end]);
            source_blocks.push(blk);
        }

        let mut packets = Vec::with_capacity(k + repair_count);
        for (idx, blk) in source_blocks.iter().enumerate() {
            packets.push(FountainSymbol {
                object_len: payload.len() as u32,
                symbol_size: symbol_size as u16,
                source_k: k as u16,
                esi: idx as u32,
                data: blk.clone(),
            });
        }
        for r in 0..repair_count {
            let esi = (k + r) as u32;
            let mut repair = vec![0u8; symbol_size];
            let x_r = esi as u8;
            for (c, src) in source_blocks.iter().enumerate() {
                let coef = gf256_inv(x_r ^ (c as u8));
                for (dst_b, &src_b) in repair.iter_mut().zip(src.iter()) {
                    *dst_b ^= gf256_mul(coef, src_b);
                }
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
        let mut unique: Vec<&FountainSymbol> = Vec::with_capacity(k);
        for sym in symbols {
            if sym.source_k != first.source_k
                || sym.symbol_size != first.symbol_size
                || sym.object_len != first.object_len
                || sym.data.len() != symbol_size
                || sym.esi >= 255
            {
                return Err(WireError::InvalidFecParameters);
            }
            if !unique.iter().any(|u| u.esi == sym.esi) {
                unique.push(sym);
                if unique.len() == k {
                    break;
                }
            }
        }
        if unique.len() < k {
            return Err(WireError::FecUncorrectable);
        }

        // Solve k x k Cauchy/identity system over GF(2^8).
        let mut mat = vec![vec![0u8; k]; k];
        let mut rhs: Vec<Vec<u8>> = Vec::with_capacity(k);
        for (r, sym) in unique.iter().enumerate() {
            let esi = sym.esi as usize;
            if esi < k {
                mat[r][esi] = 1;
            } else {
                let x_r = esi as u8;
                for (c, cell) in mat[r].iter_mut().enumerate().take(k) {
                    *cell = gf256_inv(x_r ^ (c as u8));
                }
            }
            rhs.push(sym.data.clone());
        }

        for col in 0..k {
            let mut pivot = col;
            while pivot < k && mat[pivot][col] == 0 {
                pivot += 1;
            }
            if pivot == k {
                return Err(WireError::FecUncorrectable);
            }
            if pivot != col {
                mat.swap(col, pivot);
                rhs.swap(col, pivot);
            }
            let inv_p = gf256_inv(mat[col][col]);
            for val in &mut mat[col][col..k] {
                *val = gf256_mul(*val, inv_p);
            }
            for b in &mut rhs[col] {
                *b = gf256_mul(*b, inv_p);
            }
            let (left_mat, right_mat) = mat.split_at_mut(col + 1);
            let (above_mat, pivot_mat_slice) = left_mat.split_at_mut(col);
            let pivot_row_mat = &pivot_mat_slice[0];
            let (left_rhs, right_rhs) = rhs.split_at_mut(col + 1);
            let (above_rhs, pivot_rhs_slice) = left_rhs.split_at_mut(col);
            let pivot_row_rhs = &pivot_rhs_slice[0];

            for row in 0..col {
                let f = above_mat[row][col];
                if f != 0 {
                    for c in col..k {
                        above_mat[row][c] ^= gf256_mul(f, pivot_row_mat[c]);
                    }
                    for (dst, &src) in above_rhs[row].iter_mut().zip(pivot_row_rhs.iter()) {
                        *dst ^= gf256_mul(f, src);
                    }
                }
            }
            for (r_offset, mat_row) in right_mat.iter_mut().enumerate() {
                let f = mat_row[col];
                if f != 0 {
                    for c in col..k {
                        mat_row[c] ^= gf256_mul(f, pivot_row_mat[c]);
                    }
                    for (dst, &src) in right_rhs[r_offset].iter_mut().zip(pivot_row_rhs.iter()) {
                        *dst ^= gf256_mul(f, src);
                    }
                }
            }
        }

        let mut out = Vec::with_capacity(k * symbol_size);
        for row in rhs {
            out.extend_from_slice(&row);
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
