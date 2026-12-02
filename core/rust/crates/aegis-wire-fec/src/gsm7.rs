//! GSM-7 single-septet Base85 armor for universal SMS delivery (`<= 160` septets).
//!
//! When consumer MVNO carriers strip or reject 8-bit binary SMS PDUs (`DCS=0x04`),
//! this module encodes a raw frame (e.g. `100 B` `RS(100,80)` AEGIS frame -> `125` GSM-7
//! septets) using strictly single-septet characters from the 3GPP TS 23.038 basic
//! alphabet—avoiding extension-table escapes (`^`, `{`, `}`, `[`, `]`, `~`, `|`, `\`)
//! that silently consume 2 septets each and trigger multipart SMS splits.

use crate::error::WireError;

/// Maximum septets in a single standard unconcatenated GSM-7 SMS.
pub const SMS_GSM7_MAX_SEPTETS: usize = 160;
/// Maximum raw bytes in a single binary (`DCS=0x04`) SMS TP-UD without UDH.
pub const SMS_BINARY_MAX_BYTES: usize = 140;
/// Maximum raw bytes per segment in concatenated binary SMS with 6-byte UDH.
pub const SMS_UDH_CONCAT_BYTES: usize = 134;

/// 85-character alphabet strictly drawn from the 3GPP TS 23.038 basic GSM-7 table
/// (1 septet per character, printable ASCII, zero control/AT-escape characters).
const GSM7_B85_ALPHABET: &[u8; 85] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+,-./:;<=>?@_\"'";

const INVALID_SYM: u8 = 0xFF;

const fn build_decode_lut() -> [u8; 256] {
    let mut lut = [INVALID_SYM; 256];
    let mut i = 0usize;
    while i < 85 {
        let b = GSM7_B85_ALPHABET[i];
        lut[b as usize] = i as u8;
        i += 1;
    }
    lut
}

const DECODE_LUT: [u8; 256] = build_decode_lut();

#[cold]
#[inline(never)]
const fn err_invalid_armor() -> WireError {
    WireError::InvalidArmor
}

#[cold]
#[inline(never)]
const fn err_buffer_too_small() -> WireError {
    WireError::BufferTooSmall
}

/// Returns `true` iff `byte` is a printable ASCII character encoded as 1 septet in
/// the 3GPP TS 23.038 basic GSM-7 table (never needing the `0x1B` escape table).
#[inline]
pub const fn is_gsm7_basic_septet(byte: u8) -> bool {
    DECODE_LUT[byte as usize] != INVALID_SYM
}

/// Computes exact encoded GSM-7 Base85 length in septets/bytes for `input_len` raw bytes.
#[inline]
pub const fn gsm7_base85_encoded_len(input_len: usize) -> usize {
    let full_chunks = input_len / 4;
    let rem = input_len % 4;
    full_chunks * 5 + if rem == 0 { 0 } else { rem + 1 }
}

/// Returns the GSM-7 septet count of `text`, returning `Err(WireError::InvalidArmor)` if any
/// byte falls outside the single-septet GSM-7 basic ASCII subset.
pub fn gsm7_septet_count(text: &[u8]) -> Result<usize, WireError> {
    let (chunks, rem) = text.as_chunks::<8>();
    for c in chunks {
        let flags = DECODE_LUT[c[0] as usize]
            | DECODE_LUT[c[1] as usize]
            | DECODE_LUT[c[2] as usize]
            | DECODE_LUT[c[3] as usize]
            | DECODE_LUT[c[4] as usize]
            | DECODE_LUT[c[5] as usize]
            | DECODE_LUT[c[6] as usize]
            | DECODE_LUT[c[7] as usize];
        if (flags & 0x80) != 0 {
            return Err(err_invalid_armor());
        }
    }
    for &b in rem {
        if (DECODE_LUT[b as usize] & 0x80) != 0 {
            return Err(err_invalid_armor());
        }
    }
    Ok(text.len())
}

/// Encodes raw bytes into GSM-7 single-septet Base85 armor inside `out`.
///
/// A `100 B` frame encodes to `125` septets (`<= 160` septet single SMS limit).
pub fn gsm7_base85_encode(input: &[u8], out: &mut [u8]) -> Result<usize, WireError> {
    let needed = gsm7_base85_encoded_len(input.len());
    if out.len() < needed {
        return Err(err_buffer_too_small());
    }
    let (in_chunks, in_rem) = input.as_chunks::<4>();
    let full_out_len = in_chunks.len() * 5;
    let (out_chunks, _) = out[..full_out_len].as_chunks_mut::<5>();
    for (src, dst) in in_chunks.iter().zip(out_chunks.iter_mut()) {
        let v0 = u32::from_be_bytes(*src);
        let q1 = v0 / 85;
        let d4 = (v0 - q1 * 85) as usize;
        let q2 = q1 / 85;
        let d3 = (q1 - q2 * 85) as usize;
        let q3 = q2 / 85;
        let d2 = (q2 - q3 * 85) as usize;
        let q4 = q3 / 85;
        let d1 = (q3 - q4 * 85) as usize;
        let d0 = q4 as usize;
        *dst = [
            GSM7_B85_ALPHABET[d0],
            GSM7_B85_ALPHABET[d1],
            GSM7_B85_ALPHABET[d2],
            GSM7_B85_ALPHABET[d3],
            GSM7_B85_ALPHABET[d4],
        ];
    }

    let mut out_idx = full_out_len;
    let rem = in_rem.len();
    if rem > 0 {
        let mut buf = [0u8; 4];
        buf[..rem].copy_from_slice(in_rem);
        // Shift right-aligned partial bytes so 1..3 bytes fit in 2..4 Base85 digits.
        let mut val = u32::from_be_bytes(buf) >> ((4 - rem) * 8);
        let out_digits = rem + 1;
        for rev in (0..out_digits).rev() {
            let q = val / 85;
            out[out_idx + rev] = GSM7_B85_ALPHABET[(val - q * 85) as usize];
            val = q;
        }
        out_idx += out_digits;
    }
    Ok(out_idx)
}

#[cold]
#[inline(never)]
fn decode_short_out_fallback(armored: &[u8], out: &mut [u8]) -> Result<usize, WireError> {
    let mut in_idx = 0usize;
    let mut out_idx = 0usize;
    while in_idx + 5 <= armored.len() {
        let mut val: u64 = 0;
        for &ch in &armored[in_idx..in_idx + 5] {
            let d = DECODE_LUT[ch as usize];
            if d == INVALID_SYM {
                return Err(err_invalid_armor());
            }
            val = val * 85 + u64::from(d);
        }
        if val > u64::from(u32::MAX) {
            return Err(err_invalid_armor());
        }
        if out_idx + 4 > out.len() {
            return Err(err_buffer_too_small());
        }
        out[out_idx..out_idx + 4].copy_from_slice(&(val as u32).to_be_bytes());
        in_idx += 5;
        out_idx += 4;
    }
    let rem = armored.len() - in_idx;
    if rem > 0 {
        let out_bytes = rem - 1;
        let mut val: u64 = 0;
        for &ch in &armored[in_idx..] {
            let d = DECODE_LUT[ch as usize];
            if d == INVALID_SYM {
                return Err(err_invalid_armor());
            }
            val = val * 85 + u64::from(d);
        }
        let max_val = (1u64 << (out_bytes * 8)) - 1;
        if val > max_val {
            return Err(err_invalid_armor());
        }
        if out_idx + out_bytes > out.len() {
            return Err(err_buffer_too_small());
        }
        let bytes = (val as u32).to_be_bytes();
        out[out_idx..out_idx + out_bytes].copy_from_slice(&bytes[4 - out_bytes..4]);
        out_idx += out_bytes;
    }
    Ok(out_idx)
}

/// Decodes GSM-7 Base85 armor into `out`, returning decoded byte count.
pub fn gsm7_base85_decode(armored: &[u8], out: &mut [u8]) -> Result<usize, WireError> {
    let rem_len = armored.len() % 5;
    if rem_len == 1 {
        return Err(err_invalid_armor());
    }
    let full_chunks = armored.len() / 5;
    let tail_out_bytes = if rem_len == 0 { 0 } else { rem_len - 1 };
    let total_out = full_chunks * 4 + tail_out_bytes;
    if out.len() < total_out {
        // Preserve exact chunk-by-chunk InvalidArmor vs BufferTooSmall precedence.
        return decode_short_out_fallback(armored, out);
    }

    let (in_chunks, in_rem) = armored.as_chunks::<5>();
    let (out_chunks, _) = out[..full_chunks * 4].as_chunks_mut::<4>();
    for (src, dst) in in_chunks.iter().zip(out_chunks.iter_mut()) {
        let d0 = DECODE_LUT[src[0] as usize];
        let d1 = DECODE_LUT[src[1] as usize];
        let d2 = DECODE_LUT[src[2] as usize];
        let d3 = DECODE_LUT[src[3] as usize];
        let d4 = DECODE_LUT[src[4] as usize];
        if ((d0 | d1 | d2 | d3 | d4) & 0x80) != 0 {
            return Err(err_invalid_armor());
        }
        let hi = u64::from(d0) * (85 * 85) + u64::from(d1) * 85 + u64::from(d2);
        let lo = u64::from(d3) * 85 + u64::from(d4);
        let val = hi * (85 * 85) + lo;
        if val > u64::from(u32::MAX) {
            return Err(err_invalid_armor());
        }
        *dst = (val as u32).to_be_bytes();
    }

    if tail_out_bytes > 0 {
        let mut val: u64 = 0;
        for &ch in in_rem {
            let d = DECODE_LUT[ch as usize];
            if (d & 0x80) != 0 {
                return Err(err_invalid_armor());
            }
            val = val * 85 + u64::from(d);
        }
        let max_val = (1u64 << (tail_out_bytes * 8)) - 1;
        if val > max_val {
            return Err(err_invalid_armor());
        }
        let bytes = (val as u32).to_be_bytes();
        let out_start = full_chunks * 4;
        out[out_start..total_out].copy_from_slice(&bytes[4 - tail_out_bytes..4]);
    }
    Ok(total_out)
}

#[cfg(feature = "alloc")]
/// Allocates and returns a GSM-7 Base85 encoded buffer.
pub fn gsm7_base85_encode_vec(input: &[u8]) -> alloc::vec::Vec<u8> {
    let mut out = alloc::vec![0u8; gsm7_base85_encoded_len(input.len())];
    let n = gsm7_base85_encode(input, &mut out).expect("pre-sized buffer");
    out.truncate(n);
    out
}

#[cfg(feature = "alloc")]
/// Allocates and returns decoded bytes from GSM-7 Base85 armor.
pub fn gsm7_base85_decode_vec(armored: &[u8]) -> Result<alloc::vec::Vec<u8>, WireError> {
    let max_out = (armored.len() / 5) * 4 + armored.len() % 5;
    let mut out = alloc::vec![0u8; max_out];
    let n = gsm7_base85_decode(armored, &mut out)?;
    out.truncate(n);
    Ok(out)
}
