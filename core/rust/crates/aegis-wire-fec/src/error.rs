//! Error types for the `#![no_std]` `aegis-wire-fec` crate.

use core::fmt;

/// Unified fail-closed error taxonomy for wire serialization, Noise cryptography,
/// replay protection, Ed25519 verification, FEC decoding, and GSM-7 armoring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireError {
    /// Input or output buffer capacity exceeded or insufficient.
    BufferTooSmall,
    /// Truncated frame or unexpected end of input.
    Truncated,
    /// Trailing unparsed bytes where exact framing is required.
    TrailingBytes,
    /// Unsupported protocol version or unknown message/handle discriminant.
    InvalidProtocolVersion,
    /// Handle prefix or digest length outside canonical bounds (`@sym`/`@ev`/`@fold`/`@obl`/`@art`/`@patch`, 4..=32 raw bytes / 8..=64 hex).
    InvalidHandle,
    /// Field length, count, or integer value violates protocol bounds.
    InvalidField,
    /// Invalid UTF-8 string in full-envelope wire frame.
    InvalidUtf8,
    /// Noise handshake state transition or parameter failure.
    NoiseHandshakeFailed,
    /// Noise AEAD decryption or Poly1305 authentication tag failure.
    AuthenticationFailed,
    /// Replay detector rejected a duplicate or out-of-window stale RF nonce.
    ReplayRejected,
    /// Noise nonce counter reached exhaustion threshold; session must rekey.
    NonceExhausted,
    /// Ed25519 signature verification failed.
    InvalidSignature,
    /// Reed-Solomon or fountain FEC parameters are invalid (`n > 255`, `nsym == 0`, etc.).
    InvalidFecParameters,
    /// Corruption or erasures exceeded the algebraic correction capability.
    FecUncorrectable,
    /// GSM-7 Base85 armor contains invalid symbol or exceeds SMS septet limit.
    InvalidArmor,
    /// Entropy source unavailable in `no_std` context.
    RngUnavailable,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::BufferTooSmall => "wire or FEC buffer capacity insufficient",
            Self::Truncated => "truncated wire frame",
            Self::TrailingBytes => "unexpected trailing bytes in canonical frame",
            Self::InvalidProtocolVersion => "unsupported AIP-v2-BIN protocol version or tag",
            Self::InvalidHandle => "invalid compact handle prefix or digest length",
            Self::InvalidField => "wire field violates protocol invariant",
            Self::InvalidUtf8 => "invalid UTF-8 text in wire envelope",
            Self::NoiseHandshakeFailed => "Noise handshake failed",
            Self::AuthenticationFailed => "AEAD authentication tag verification failed",
            Self::ReplayRejected => "duplicate or stale RF nonce rejected by replay window",
            Self::NonceExhausted => "Noise session nonce exhausted; rekey required",
            Self::InvalidSignature => "Ed25519 signature verification failed",
            Self::InvalidFecParameters => "invalid FEC block or parity configuration",
            Self::FecUncorrectable => "erasure or corruption count exceeded FEC capability",
            Self::InvalidArmor => "invalid GSM-7 Base85 armor or SMS septet overflow",
            Self::RngUnavailable => "cryptographic RNG unavailable",
        };
        f.write_str(msg)
    }
}

#[cfg(feature = "std")]
impl std::error::Error for WireError {}
