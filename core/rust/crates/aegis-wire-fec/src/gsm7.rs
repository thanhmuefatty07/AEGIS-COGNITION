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

const fn build_decode_lut() -> [u8; 128] {
    let mut lut = [INVALID_SYM; 128];
    let mut i = 0usize;
    while i < 85 {
        let b = GSM7_B85_ALPHABET[i];
        lut[b as usize] = i as u8;
        i += 1;
    }
    lut
}

const DECODE_LUT: [u8; 128] = build_decode_lut();

/// Returns `true` iff `byte` is a printable ASCII character encoded as 1 septet in
/// the 3GPP TS 23.038 basic GSM-7 table (never needing the `0x1B` escape table).
#[inline]
pub const fn is_gsm7_basic_septet(byte: u8) -> bool {
    matches!(
        byte,
        b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
            | b'!'
            | b'"'
            | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b'-'
            | b'.'
            | b'/'
            | b':'
            | b';'
            | b'<'
            | b'='
            | b'>'
            | b'?'
            | b'@'
            | b'_'
    )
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
    for &b in text {
        if !is_gsm7_basic_septet(b) {
            return Err(WireError::InvalidArmor);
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
        return Err(WireError::BufferTooSmall);
    }
    let mut in_idx = 0usize;
    let mut out_idx = 0usize;
    while in_idx + 4 <= input.len() {
        let mut val = u32::from_be_bytes([
            input[in_idx],
            input[in_idx + 1],
            input[in_idx + 2],
            input[in_idx + 3],
        ]);
        for rev in (0..5).rev() {
            out[out_idx + rev] = GSM7_B85_ALPHABET[(val % 85) as usize];
            val /= 85;
        }
        in_idx += 4;
        out_idx += 5;
    }
    let rem = input.len() - in_idx;
    if rem > 0 {
        let mut buf = [0u8; 4];
        let mut i = 0usize;
        while i < rem {
            buf[i] = input[in_idx + i];
            i += 1;
        }
        let mut val = u32::from_be_bytes(buf);
        // Shift right-aligned partial bytes so 1..3 bytes fit in 2..4 Base85 digits.
        val >>= (4 - rem) * 8;
        let out_digits = rem + 1;
        for rev in (0..out_digits).rev() {
            out[out_idx + rev] = GSM7_B85_ALPHABET[(val % 85) as usize];
            val /= 85;
        }
        out_idx += out_digits;
    }
    Ok(out_idx)
}

/// Decodes GSM-7 Base85 armor into `out`, returning decoded byte count.
pub fn gsm7_base85_decode(armored: &[u8], out: &mut [u8]) -> Result<usize, WireError> {
    if armored.len() % 5 == 1 {
        return Err(WireError::InvalidArmor);
    }
    let mut in_idx = 0usize;
    let mut out_idx = 0usize;
    while in_idx + 5 <= armored.len() {
        let mut val: u64 = 0;
        for &ch in &armored[in_idx..in_idx + 5] {
            if ch >= 128 {
                return Err(WireError::InvalidArmor);
            }
            let d = DECODE_LUT[ch as usize];
            if d == INVALID_SYM {
                return Err(WireError::InvalidArmor);
            }
            val = val * 85 + u64::from(d);
        }
        if val > u64::from(u32::MAX) {
            return Err(WireError::InvalidArmor);
        }
        if out_idx + 4 > out.len() {
            return Err(WireError::BufferTooSmall);
        }
        let bytes = (val as u32).to_be_bytes();
        out[out_idx..out_idx + 4].copy_from_slice(&bytes);
        in_idx += 5;
        out_idx += 4;
    }
    let rem = armored.len() - in_idx;
    if rem > 0 {
        let out_bytes = rem - 1;
        let mut val: u64 = 0;
        for &ch in &armored[in_idx..] {
            if ch >= 128 {
                return Err(WireError::InvalidArmor);
            }
            let d = DECODE_LUT[ch as usize];
            if d == INVALID_SYM {
                return Err(WireError::InvalidArmor);
            }
            val = val * 85 + u64::from(d);
        }
        let max_val = (1u64 << (out_bytes * 8)) - 1;
        if val > max_val {
            return Err(WireError::InvalidArmor);
        }
        if out_idx + out_bytes > out.len() {
            return Err(WireError::BufferTooSmall);
        }
        let bytes = (val as u32).to_be_bytes();
        out[out_idx..out_idx + out_bytes].copy_from_slice(&bytes[4 - out_bytes..4]);
        out_idx += out_bytes;
    }
    Ok(out_idx)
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
