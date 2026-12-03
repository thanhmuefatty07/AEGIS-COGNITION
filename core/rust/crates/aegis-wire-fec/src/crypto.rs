//! Vetted `#![no_std]` cryptography for `aegis-wire-fec` (zero custom ciphers or KDFs).
//!
//! - Handshakes & Transport AEAD: `snow` (`Noise_IK_25519_ChaChaPoly_BLAKE2s` 0-RTT &
//!   `Noise_XX_25519_ChaChaPoly_BLAKE2s` 1.5-RTT) using `StatelessTransportState`.
//! - Replay Protection: `ReplayWindow64` (64-bit WireGuard-style O(1) sliding window,
//!   17 bytes RAM, verified read-only before AEAD decrypt and committed only post-auth).
//! - Non-repudiable Audit Auth: `ed25519-dalek` over domain-separated `AuditVoteFrame` (129B)
//!   and `AuditConsensusVerdictFrame` (128B) frames.
//! - Secret Scrubbing: `zeroize::Zeroize` on ephemeral/static secret keys and plaintext buffers.

use crate::codec::{AuditConsensusVerdictFrame, AuditVoteFrame};
use crate::error::WireError;
use blake2::{Blake2s256, Digest as BlakeDigest};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::AeadInPlace};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use snow::resolvers::CryptoResolver;
use snow::types::{Cipher, Dh, Hash, Random};
use snow::{Builder, HandshakeState, StatelessTransportState};
use zeroize::Zeroize;

extern crate alloc;
use alloc::boxed::Box;

/// Official Noise IK pattern (0-RTT with pinned responder static X25519 public key).
pub const AEGIS_NOISE_IK_PATTERN: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
/// Official Noise XX pattern (1.5-RTT mutual discovery / pairing without pre-pinned key).
pub const AEGIS_NOISE_XX_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";

/// Wire frame protocol version 2 encoded in upper 4 bits of byte 0 (`0x20`).
pub const FRAME_VERSION_2: u8 = 0x20;
/// Outer frame carries Reed-Solomon / FEC parity suffix.
pub const FLAG_FEC: u8 = 0x01;
/// Outer frame is part of a multi-packet fragment / fountain block.
pub const FLAG_FRAG: u8 = 0x02;
/// Outer frame carries a Noise handshake message (`IK` or `XX`) rather than transport data.
pub const FLAG_NOISE_HS: u8 = 0x04;
/// Outer frame uses 2-byte `u16` payload length (`> 255 B` MTU).
pub const FLAG_EXTENDED_LEN: u8 = 0x08;

/// Standard transport header length for MTU <= 255B (`10 B`).
pub const TRANSPORT_HEADER_LEN_SHORT: usize = 10;
/// Extended transport header length for MTU > 255B (`11 B`).
pub const TRANSPORT_HEADER_LEN_LONG: usize = 11;
/// Poly1305 AEAD authentication tag length (`16 B`).
pub const AEAD_TAG_LEN: usize = 16;
/// Ed25519 detached signature length (`64 B`).
pub const ED25519_SIG_LEN: usize = 64;
/// Maximum messages before Noise session rekey is forced (`2^32 - 1` counter per epoch).
pub const REKEY_COUNTER_LIMIT: u32 = u32::MAX;

const DOMAIN_AUDIT_VOTE: &[u8] = b"AEGIS-AIP2-AUDIT-VOTE-v1";
const DOMAIN_AUDIT_VERDICT: &[u8] = b"AEGIS-AIP2-AUDIT-VERDICT-v1";

/// Entropy provider trait enabling Noise key generation in `#![no_std]` targets without `std`.
pub trait NoiseEntropy: Send + Sync {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), WireError>;
}

#[cfg(feature = "std")]
#[derive(Clone, Copy, Default)]
/// Host OS CSPRNG entropy backed directly by `getrandom`.
pub struct OsNoiseEntropy;

#[cfg(feature = "std")]
impl NoiseEntropy for OsNoiseEntropy {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), WireError> {
        getrandom::fill(dest).map_err(|_| WireError::RngUnavailable)
    }
}

/// Deterministic `no_std`-compatible seeded entropy adapter (e.g. from hardware TRNG + BLAKE3).
#[derive(Clone)]
pub struct SeededNoiseEntropy {
    seed: [u8; 32],
    counter: u64,
}

impl SeededNoiseEntropy {
    /// Creates an entropy stream seeded by a 32-byte hardware TRNG or test seed.
    pub const fn new(seed: [u8; 32]) -> Self {
        Self { seed, counter: 0 }
    }
}

impl Drop for SeededNoiseEntropy {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.counter.zeroize();
    }
}

impl NoiseEntropy for SeededNoiseEntropy {
    fn fill_entropy(&mut self, dest: &mut [u8]) -> Result<(), WireError> {
        let mut offset = 0usize;
        while offset < dest.len() {
            let mut hasher = blake3::Hasher::new_keyed(&self.seed);
            hasher.update(&self.counter.to_le_bytes());
            self.counter = self.counter.wrapping_add(1);
            let mut block = *hasher.finalize().as_bytes();
            let take = (dest.len() - offset).min(32);
            dest[offset..offset + take].copy_from_slice(&block[..take]);
            block.zeroize();
            offset += take;
        }
        Ok(())
    }
}

#[derive(Default)]
struct PatchedDh25519 {
    privkey: [u8; 32],
    pubkey: [u8; 32],
}

impl Drop for PatchedDh25519 {
    fn drop(&mut self) {
        self.privkey.zeroize();
        self.pubkey.zeroize();
    }
}

impl Dh for PatchedDh25519 {
    fn name(&self) -> &'static str {
        "25519"
    }

    fn pub_len(&self) -> usize {
        32
    }

    fn priv_len(&self) -> usize {
        32
    }

    fn set(&mut self, privkey: &[u8]) {
        self.privkey.copy_from_slice(privkey);
        let secret = x25519_dalek::StaticSecret::from(self.privkey);
        self.pubkey = *x25519_dalek::PublicKey::from(&secret).as_bytes();
    }

    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), snow::Error> {
        let mut seed = [0u8; 32];
        rng.try_fill_bytes(&mut seed)?;
        self.set(&seed);
        seed.zeroize();
        Ok(())
    }

    fn pubkey(&self) -> &[u8] {
        &self.pubkey
    }

    fn privkey(&self) -> &[u8] {
        &self.privkey
    }

    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        if pubkey.len() < 32 || out.len() < 32 {
            return Err(snow::Error::Dh);
        }
        let mut peer_bytes = [0u8; 32];
        peer_bytes.copy_from_slice(&pubkey[..32]);
        let secret = x25519_dalek::StaticSecret::from(self.privkey);
        let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer_bytes));
        if !shared.was_contributory() {
            return Err(snow::Error::Dh);
        }
        out[..32].copy_from_slice(shared.as_bytes());
        Ok(())
    }
}

const SNOW_TAGLEN: usize = 16;

#[derive(Default)]
struct PatchedChaChaPoly {
    key: [u8; 32],
}

impl Drop for PatchedChaChaPoly {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl Cipher for PatchedChaChaPoly {
    fn name(&self) -> &'static str {
        "ChaChaPoly"
    }

    fn set(&mut self, key: &[u8; 32]) {
        self.key.copy_from_slice(key);
    }

    fn encrypt(&self, nonce: u64, authtext: &[u8], plaintext: &[u8], out: &mut [u8]) -> usize {
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..].copy_from_slice(&nonce.to_le_bytes());
        out[..plaintext.len()].copy_from_slice(plaintext);
        let tag = ChaCha20Poly1305::new(&self.key.into())
            .encrypt_in_place_detached(&nonce_bytes.into(), authtext, &mut out[..plaintext.len()])
            .expect("ChaCha20Poly1305 encrypt within Noise payload bounds");
        out[plaintext.len()..plaintext.len() + tag.len()].copy_from_slice(&tag);
        plaintext.len() + tag.len()
    }

    fn decrypt(
        &self,
        nonce: u64,
        authtext: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, snow::Error> {
        if ciphertext.len() < SNOW_TAGLEN {
            return Err(snow::Error::Decrypt);
        }
        let message_len = ciphertext.len() - SNOW_TAGLEN;
        if out.len() < message_len {
            return Err(snow::Error::Decrypt);
        }
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..].copy_from_slice(&nonce.to_le_bytes());
        out[..message_len].copy_from_slice(&ciphertext[..message_len]);
        ChaCha20Poly1305::new(&self.key.into())
            .decrypt_in_place_detached(
                &nonce_bytes.into(),
                authtext,
                &mut out[..message_len],
                ciphertext[message_len..].into(),
            )
            .map_err(|_| snow::Error::Decrypt)?;
        Ok(message_len)
    }
}

#[derive(Default)]
struct PatchedBlake2s {
    hasher: Blake2s256,
}

impl Hash for PatchedBlake2s {
    fn name(&self) -> &'static str {
        "BLAKE2s"
    }

    fn block_len(&self) -> usize {
        64
    }

    fn hash_len(&self) -> usize {
        32
    }

    fn reset(&mut self) {
        self.hasher = Blake2s256::default();
    }

    fn input(&mut self, data: &[u8]) {
        BlakeDigest::update(&mut self.hasher, data);
    }

    fn result(&mut self, out: &mut [u8]) {
        let digest = BlakeDigest::finalize_reset(&mut self.hasher);
        out[..32].copy_from_slice(&digest);
    }
}

struct BridgedRandom<E: NoiseEntropy>(E);

impl<E: NoiseEntropy> Random for BridgedRandom<E> {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), snow::Error> {
        self.0.fill_entropy(dest).map_err(|_| snow::Error::Rng)
    }
}

struct BridgedResolver<E: NoiseEntropy + Clone + 'static> {
    entropy: E,
}

impl<E: NoiseEntropy + Clone + 'static> CryptoResolver for BridgedResolver<E> {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        Some(Box::new(BridgedRandom(self.entropy.clone())))
    }

    fn resolve_dh(&self, choice: &snow::params::DHChoice) -> Option<Box<dyn Dh>> {
        match choice {
            snow::params::DHChoice::Curve25519 => Some(Box::new(PatchedDh25519::default())),
            _ => None,
        }
    }

    fn resolve_hash(&self, choice: &snow::params::HashChoice) -> Option<Box<dyn Hash>> {
        match choice {
            snow::params::HashChoice::Blake2s => Some(Box::new(PatchedBlake2s::default())),
            _ => None,
        }
    }

    fn resolve_cipher(&self, choice: &snow::params::CipherChoice) -> Option<Box<dyn Cipher>> {
        match choice {
            snow::params::CipherChoice::ChaChaPoly => Some(Box::new(PatchedChaChaPoly::default())),
            _ => None,
        }
    }
}

/// Constructs a custom `snow` cryptographic resolver backed by patched `x25519-dalek 3.0`,
/// `ChaCha20Poly1305`, `BLAKE2s`, and the supplied `NoiseEntropy` source.
#[cfg(feature = "alloc")]
pub fn bridged_crypto_resolver<E: NoiseEntropy + Clone + 'static>(
    entropy: E,
) -> snow::resolvers::BoxedCryptoResolver {
    alloc::boxed::Box::new(BridgedResolver { entropy })
}

/// 64-bit sliding anti-replay window (`O(1)` time, 17 bytes RAM, WireGuard RFC 6479 model).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplayWindow64 {
    highest_seq: u64,
    bitmap: u64,
    initialized: bool,
}

impl ReplayWindow64 {
    /// Creates an empty replay detector.
    pub const fn new() -> Self {
        Self {
            highest_seq: 0,
            bitmap: 0,
            initialized: false,
        }
    }

    /// Read-only pre-check BEFORE AEAD verification so spoofed high nonces cannot poison state.
    pub fn check(&self, nonce: u64) -> Result<(), WireError> {
        if nonce >= (1u64 << 60) {
            return Err(WireError::NonceExhausted);
        }
        if !self.initialized {
            return Ok(());
        }
        if nonce > self.highest_seq {
            return Ok(());
        }
        let diff = self.highest_seq - nonce;
        if diff >= 64 {
            return Err(WireError::ReplayRejected);
        }
        if (self.bitmap & (1u64 << diff)) != 0 {
            return Err(WireError::ReplayRejected);
        }
        Ok(())
    }

    /// Commits an authenticated `nonce` after AEAD tag verification succeeds.
    pub fn commit(&mut self, nonce: u64) -> Result<(), WireError> {
        self.check(nonce)?;
        if !self.initialized {
            self.highest_seq = nonce;
            self.bitmap = 1;
            self.initialized = true;
            return Ok(());
        }
        if nonce > self.highest_seq {
            let shift = nonce - self.highest_seq;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest_seq = nonce;
        } else {
            let diff = self.highest_seq - nonce;
            self.bitmap |= 1u64 << diff;
        }
        Ok(())
    }

    /// Highest authenticated sequence counter seen so far.
    #[inline]
    pub const fn highest_seq(&self) -> Option<u64> {
        if self.initialized {
            Some(self.highest_seq)
        } else {
            None
        }
    }
}

impl Default for ReplayWindow64 {
    fn default() -> Self {
        Self::new()
    }
}

/// Zeroizing Curve25519 static keypair container.
#[derive(Clone)]
pub struct StaticKeypair {
    pub private: [u8; 32],
    pub public: [u8; 32],
}

impl Drop for StaticKeypair {
    fn drop(&mut self) {
        self.private.zeroize();
        self.public.zeroize();
    }
}

impl StaticKeypair {
    /// Generates an X25519 static keypair using the provided `#![no_std]` entropy source.
    pub fn generate<E: NoiseEntropy + Clone + 'static>(entropy: E) -> Result<Self, WireError> {
        let params: snow::params::NoiseParams = AEGIS_NOISE_IK_PATTERN
            .parse()
            .map_err(|_| WireError::NoiseHandshakeFailed)?;
        let builder = Builder::with_resolver(params, Box::new(BridgedResolver { entropy }));
        let kp = builder
            .generate_keypair()
            .map_err(|_| WireError::RngUnavailable)?;
        let mut private = [0u8; 32];
        let mut public = [0u8; 32];
        private.copy_from_slice(&kp.private);
        public.copy_from_slice(&kp.public);
        Ok(Self { private, public })
    }
}

/// Noise handshake mode selected by link policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NoiseMode {
    /// `Noise_IK_25519_ChaChaPoly_BLAKE2s` (0-RTT with pinned remote static public key).
    IkPinned,
    /// `Noise_XX_25519_ChaChaPoly_BLAKE2s` (1.5-RTT mutual static key discovery).
    XxPairing,
}

/// Parsed outer frame header (`10 B` short or `11 B` extended).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WireFrameHeader {
    pub flags: u8,
    pub session_short_id: u32,
    pub nonce_counter: u32,
    pub payload_len: u16,
}

impl WireFrameHeader {
    /// Exact encoded header size (`10 B` for `payload_len <= 255`, else `11 B`).
    #[inline]
    pub const fn encoded_len(&self) -> usize {
        if (self.flags & FLAG_EXTENDED_LEN) != 0 {
            TRANSPORT_HEADER_LEN_LONG
        } else {
            TRANSPORT_HEADER_LEN_SHORT
        }
    }

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        let ext = self.payload_len > 255 || (self.flags & FLAG_EXTENDED_LEN) != 0;
        let flags = if ext {
            self.flags | FLAG_EXTENDED_LEN
        } else {
            self.flags & !FLAG_EXTENDED_LEN
        };
        let hdr_len = if ext {
            TRANSPORT_HEADER_LEN_LONG
        } else {
            TRANSPORT_HEADER_LEN_SHORT
        };
        if out.len() < hdr_len {
            return Err(WireError::BufferTooSmall);
        }
        out[0] = FRAME_VERSION_2 | (flags & 0x0F);
        out[1..5].copy_from_slice(&self.session_short_id.to_be_bytes());
        out[5..9].copy_from_slice(&self.nonce_counter.to_be_bytes());
        if ext {
            let bytes = self.payload_len.to_be_bytes();
            out[9] = bytes[0];
            out[10] = bytes[1];
        } else {
            out[9] = self.payload_len as u8;
        }
        Ok(hdr_len)
    }

    pub fn decode(input: &[u8]) -> Result<(Self, usize), WireError> {
        if input.len() < TRANSPORT_HEADER_LEN_SHORT {
            return Err(WireError::Truncated);
        }
        let ver_flags = input[0];
        if (ver_flags & 0xF0) != FRAME_VERSION_2 {
            return Err(WireError::InvalidProtocolVersion);
        }
        let flags = ver_flags & 0x0F;
        let session_short_id = u32::from_be_bytes([input[1], input[2], input[3], input[4]]);
        let nonce_counter = u32::from_be_bytes([input[5], input[6], input[7], input[8]]);
        if (flags & FLAG_EXTENDED_LEN) != 0 {
            if input.len() < TRANSPORT_HEADER_LEN_LONG {
                return Err(WireError::Truncated);
            }
            let payload_len = u16::from_be_bytes([input[9], input[10]]);
            Ok((
                Self {
                    flags,
                    session_short_id,
                    nonce_counter,
                    payload_len,
                },
                TRANSPORT_HEADER_LEN_LONG,
            ))
        } else {
            Ok((
                Self {
                    flags,
                    session_short_id,
                    nonce_counter,
                    payload_len: u16::from(input[9]),
                },
                TRANSPORT_HEADER_LEN_SHORT,
            ))
        }
    }
}

/// Active Noise handshake wrapper supporting IK (0-RTT) and XX (1.5-RTT).
pub struct AegisNoiseHandshake {
    state: HandshakeState,
    session_short_id: u32,
}

impl AegisNoiseHandshake {
    /// Starts a `Noise_IK_25519_ChaChaPoly_BLAKE2s` initiator handshake (0-RTT capable).
    pub fn initiate_ik<E: NoiseEntropy + Clone + 'static>(
        entropy: E,
        local_private: &[u8; 32],
        remote_static_pub: &[u8; 32],
        prologue: &[u8],
        session_short_id: u32,
    ) -> Result<Self, WireError> {
        let params = AEGIS_NOISE_IK_PATTERN
            .parse()
            .map_err(|_| WireError::NoiseHandshakeFailed)?;
        let state = Builder::with_resolver(params, Box::new(BridgedResolver { entropy }))
            .local_private_key(local_private)
            .map_err(|_| WireError::NoiseHandshakeFailed)?
            .remote_public_key(remote_static_pub)
            .map_err(|_| WireError::NoiseHandshakeFailed)?
            .prologue(prologue)
            .map_err(|_| WireError::NoiseHandshakeFailed)?
            .build_initiator()
            .map_err(|_| WireError::NoiseHandshakeFailed)?;
        Ok(Self {
            state,
            session_short_id,
        })
    }

    /// Starts a `Noise_IK_25519_ChaChaPoly_BLAKE2s` responder handshake.
    pub fn respond_ik<E: NoiseEntropy + Clone + 'static>(
        entropy: E,
        local_private: &[u8; 32],
        prologue: &[u8],
        session_short_id: u32,
    ) -> Result<Self, WireError> {
        let params = AEGIS_NOISE_IK_PATTERN
            .parse()
            .map_err(|_| WireError::NoiseHandshakeFailed)?;
        let state = Builder::with_resolver(params, Box::new(BridgedResolver { entropy }))
            .local_private_key(local_private)
            .map_err(|_| WireError::NoiseHandshakeFailed)?
            .prologue(prologue)
            .map_err(|_| WireError::NoiseHandshakeFailed)?
            .build_responder()
            .map_err(|_| WireError::NoiseHandshakeFailed)?;
        Ok(Self {
            state,
            session_short_id,
        })
    }

    /// Starts a `Noise_XX_25519_ChaChaPoly_BLAKE2s` initiator handshake (1.5-RTT discovery).
    pub fn initiate_xx<E: NoiseEntropy + Clone + 'static>(
        entropy: E,
        local_private: &[u8; 32],
        prologue: &[u8],
        session_short_id: u32,
    ) -> Result<Self, WireError> {
        let params = AEGIS_NOISE_XX_PATTERN
            .parse()
            .map_err(|_| WireError::NoiseHandshakeFailed)?;
        let state = Builder::with_resolver(params, Box::new(BridgedResolver { entropy }))
            .local_private_key(local_private)
            .map_err(|_| WireError::NoiseHandshakeFailed)?
            .prologue(prologue)
            .map_err(|_| WireError::NoiseHandshakeFailed)?
            .build_initiator()
            .map_err(|_| WireError::NoiseHandshakeFailed)?;
        Ok(Self {
            state,
            session_short_id,
        })
    }

    /// Starts a `Noise_XX_25519_ChaChaPoly_BLAKE2s` responder handshake.
    pub fn respond_xx<E: NoiseEntropy + Clone + 'static>(
        entropy: E,
        local_private: &[u8; 32],
        prologue: &[u8],
        session_short_id: u32,
    ) -> Result<Self, WireError> {
        let params = AEGIS_NOISE_XX_PATTERN
            .parse()
            .map_err(|_| WireError::NoiseHandshakeFailed)?;
        let state = Builder::with_resolver(params, Box::new(BridgedResolver { entropy }))
            .local_private_key(local_private)
            .map_err(|_| WireError::NoiseHandshakeFailed)?
            .prologue(prologue)
            .map_err(|_| WireError::NoiseHandshakeFailed)?
            .build_responder()
            .map_err(|_| WireError::NoiseHandshakeFailed)?;
        Ok(Self {
            state,
            session_short_id,
        })
    }

    /// Writes the next Noise handshake flight into `out` wrapped with `10 B` `WireFrameHeader`.
    pub fn write_flight(&mut self, payload: &[u8], out: &mut [u8]) -> Result<usize, WireError> {
        let hdr_len = if payload.len() + 96 > 255 {
            TRANSPORT_HEADER_LEN_LONG
        } else {
            TRANSPORT_HEADER_LEN_SHORT
        };
        if out.len() <= hdr_len {
            return Err(WireError::BufferTooSmall);
        }
        let hs_len = self
            .state
            .write_message(payload, &mut out[hdr_len..])
            .map_err(|_| WireError::NoiseHandshakeFailed)?;
        let mut flags = FLAG_NOISE_HS;
        if hdr_len == TRANSPORT_HEADER_LEN_LONG {
            flags |= FLAG_EXTENDED_LEN;
        }
        let hdr = WireFrameHeader {
            flags,
            session_short_id: self.session_short_id,
            nonce_counter: 0,
            payload_len: u16::try_from(hs_len).map_err(|_| WireError::BufferTooSmall)?,
        };
        hdr.encode(&mut out[..hdr_len])?;
        Ok(hdr_len + hs_len)
    }

    /// Reads the next Noise handshake flight from `frame` and writes its authenticated payload to `out_payload`.
    pub fn read_flight(
        &mut self,
        frame: &[u8],
        out_payload: &mut [u8],
    ) -> Result<usize, WireError> {
        let (hdr, hdr_len) = WireFrameHeader::decode(frame)?;
        if (hdr.flags & FLAG_NOISE_HS) == 0 || hdr.session_short_id != self.session_short_id {
            return Err(WireError::NoiseHandshakeFailed);
        }
        let msg_end = hdr_len + usize::from(hdr.payload_len);
        if frame.len() != msg_end {
            return Err(WireError::Truncated);
        }
        self.state
            .read_message(&frame[hdr_len..msg_end], out_payload)
            .map_err(|_| WireError::AuthenticationFailed)
    }

    #[inline]
    pub fn is_finished(&self) -> bool {
        self.state.is_handshake_finished()
    }

    /// Returns the authenticated peer static X25519 key once learned.
    pub fn remote_static(&self) -> Option<[u8; 32]> {
        self.state.get_remote_static().and_then(|s| {
            if s.len() == 32 {
                let mut out = [0u8; 32];
                out.copy_from_slice(s);
                Some(out)
            } else {
                None
            }
        })
    }

    /// Transitions a finished handshake into stateless transport mode with 64-bit replay protection.
    pub fn into_session(self) -> Result<AegisNoiseSession, WireError> {
        let remote_static = self.remote_static();
        let transport = self
            .state
            .into_stateless_transport_mode()
            .map_err(|_| WireError::NoiseHandshakeFailed)?;
        Ok(AegisNoiseSession {
            transport,
            session_short_id: self.session_short_id,
            tx_nonce: 0,
            rx_replay: ReplayWindow64::new(),
            remote_static,
        })
    }
}

/// Established Noise transport session using `StatelessTransportState` + `ReplayWindow64`.
///
/// Total per-frame overhead is `26 B` (`10 B` header + `16 B` Poly1305 tag) for `payload <= 255 B`,
/// and `27 B` for `payload > 255 B`.
pub struct AegisNoiseSession {
    transport: StatelessTransportState,
    session_short_id: u32,
    tx_nonce: u32,
    rx_replay: ReplayWindow64,
    remote_static: Option<[u8; 32]>,
}

impl AegisNoiseSession {
    /// Returns the short session ID bound into every outer frame header.
    #[inline]
    pub const fn session_short_id(&self) -> u32 {
        self.session_short_id
    }

    /// Returns the authenticated remote X25519 static public key if known.
    #[inline]
    pub const fn remote_static(&self) -> Option<[u8; 32]> {
        self.remote_static
    }

    /// Returns current transmit counter.
    #[inline]
    pub const fn tx_nonce(&self) -> u32 {
        self.tx_nonce
    }

    #[inline]
    const fn compute_aead_nonce(flags: u8, counter: u32) -> u64 {
        // Bind all 4 outer wire flag bits (`FLAG_FEC | FLAG_FRAG | FLAG_NOISE_HS | FLAG_EXTENDED_LEN`)
        // into bits 60..63 of the 64-bit AEAD nonce so any wire bit-flip or short<->extended
        // framing malleation triggers Poly1305 authentication failure with zero extra header bytes.
        (((flags & 0x0F) as u64) << 60) | (counter as u64)
    }

    /// Encrypts and authenticates `plaintext` into `out`, returning total wire frame length (`P + 26` for `P <= 255`).
    pub fn seal_frame(
        &mut self,
        flags: u8,
        plaintext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, WireError> {
        if (flags & FLAG_NOISE_HS) != 0 {
            return Err(WireError::InvalidField);
        }
        if self.tx_nonce == REKEY_COUNTER_LIMIT {
            return Err(WireError::NonceExhausted);
        }
        let payload_len = u16::try_from(plaintext.len()).map_err(|_| WireError::BufferTooSmall)?;
        let ext = plaintext.len() > 255;
        let hdr_len = if ext {
            TRANSPORT_HEADER_LEN_LONG
        } else {
            TRANSPORT_HEADER_LEN_SHORT
        };
        let total_len = hdr_len + plaintext.len() + AEAD_TAG_LEN;
        if out.len() < total_len {
            return Err(WireError::BufferTooSmall);
        }

        let clean_flags =
            (flags & (FLAG_FEC | FLAG_FRAG)) | if ext { FLAG_EXTENDED_LEN } else { 0 };
        let counter = self.tx_nonce;
        let aead_nonce = Self::compute_aead_nonce(clean_flags, counter);
        let hdr = WireFrameHeader {
            flags: clean_flags,
            session_short_id: self.session_short_id,
            nonce_counter: counter,
            payload_len,
        };
        hdr.encode(&mut out[..hdr_len])?;
        let ct_len = self
            .transport
            .write_message(aead_nonce, plaintext, &mut out[hdr_len..])
            .map_err(|_| WireError::NoiseHandshakeFailed)?;
        if ct_len != plaintext.len() + AEAD_TAG_LEN {
            return Err(WireError::NoiseHandshakeFailed);
        }
        self.tx_nonce = self
            .tx_nonce
            .checked_add(1)
            .ok_or(WireError::NonceExhausted)?;
        Ok(hdr_len + ct_len)
    }

    /// Verifies, replays-checks, and decrypts a sealed `OuterWireFrame` into `out_plaintext`.
    ///
    /// Returns `(flags, plaintext_len)`. Fails closed on any bit flip, stale nonce, or replay.
    pub fn open_frame(
        &mut self,
        frame: &[u8],
        out_plaintext: &mut [u8],
    ) -> Result<(u8, usize), WireError> {
        let (hdr, hdr_len) = WireFrameHeader::decode(frame)?;
        if (hdr.flags & FLAG_NOISE_HS) != 0 || hdr.session_short_id != self.session_short_id {
            return Err(WireError::AuthenticationFailed);
        }
        // Reject non-canonical header framing (short <= 255B must not set FLAG_EXTENDED_LEN).
        if ((hdr.flags & FLAG_EXTENDED_LEN) != 0) != (hdr.payload_len > 255) {
            return Err(WireError::AuthenticationFailed);
        }
        let expected_len = hdr_len + usize::from(hdr.payload_len) + AEAD_TAG_LEN;
        if frame.len() != expected_len {
            return Err(WireError::Truncated);
        }
        if out_plaintext.len() < usize::from(hdr.payload_len) {
            return Err(WireError::BufferTooSmall);
        }
        // Check O(1) sliding replay window BEFORE touching cipher state.
        self.rx_replay.check(u64::from(hdr.nonce_counter))?;
        let aead_nonce = Self::compute_aead_nonce(hdr.flags, hdr.nonce_counter);
        let pt_len = self
            .transport
            .read_message(aead_nonce, &frame[hdr_len..expected_len], out_plaintext)
            .map_err(|_| WireError::AuthenticationFailed)?;
        if pt_len != usize::from(hdr.payload_len) {
            return Err(WireError::AuthenticationFailed);
        }
        // Commit replay window strictly AFTER Poly1305 authentication succeeds.
        self.rx_replay.commit(u64::from(hdr.nonce_counter))?;
        Ok((hdr.flags, pt_len))
    }
}

/// Seals a `39 B` `AuditVoteFrame` + detached Ed25519 signature (`64 B`) inside Noise (`103 + 26 = 129 B`).
///
/// Sealing the signature inside Noise AEAD ensures any radio bit-flip is rejected by Poly1305
/// before `ReplayWindow64` commits the nonce.
pub fn sign_and_seal_audit_vote(
    session: &mut AegisNoiseSession,
    signing_key: &SigningKey,
    vote: &AuditVoteFrame,
    out: &mut [u8],
) -> Result<usize, WireError> {
    let mut pt = [0u8; 240];
    let pt_len = vote.encode(&mut pt)?;
    let mut sig_msg = [0u8; 280];
    sig_msg[..DOMAIN_AUDIT_VOTE.len()].copy_from_slice(DOMAIN_AUDIT_VOTE);
    sig_msg[DOMAIN_AUDIT_VOTE.len()..DOMAIN_AUDIT_VOTE.len() + pt_len]
        .copy_from_slice(&pt[..pt_len]);
    let sig: Signature = signing_key.sign(&sig_msg[..DOMAIN_AUDIT_VOTE.len() + pt_len]);
    sig_msg.zeroize();

    if pt_len + ED25519_SIG_LEN > pt.len() {
        pt.zeroize();
        return Err(WireError::BufferTooSmall);
    }
    pt[pt_len..pt_len + ED25519_SIG_LEN].copy_from_slice(&sig.to_bytes());
    let noise_res = session.seal_frame(0, &pt[..pt_len + ED25519_SIG_LEN], out);
    pt.zeroize();
    noise_res
}

/// Opens and verifies BOTH Noise AEAD and Ed25519 signature on a signed `AuditVoteFrame`.
pub fn open_and_verify_audit_vote(
    session: &mut AegisNoiseSession,
    verifying_key: &VerifyingKey,
    frame: &[u8],
) -> Result<AuditVoteFrame, WireError> {
    let mut inner = [0u8; 240];
    let (_flags, inner_len) = session.open_frame(frame, &mut inner)?;
    if inner_len <= ED25519_SIG_LEN {
        inner.zeroize();
        return Err(WireError::Truncated);
    }
    let split = inner_len - ED25519_SIG_LEN;
    let sig_bytes: [u8; 64] = inner[split..inner_len]
        .try_into()
        .map_err(|_| WireError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);

    let mut sig_msg = [0u8; 280];
    sig_msg[..DOMAIN_AUDIT_VOTE.len()].copy_from_slice(DOMAIN_AUDIT_VOTE);
    sig_msg[DOMAIN_AUDIT_VOTE.len()..DOMAIN_AUDIT_VOTE.len() + split]
        .copy_from_slice(&inner[..split]);
    let verified = verifying_key.verify_strict(&sig_msg[..DOMAIN_AUDIT_VOTE.len() + split], &sig);
    sig_msg.zeroize();
    if verified.is_err() {
        inner.zeroize();
        return Err(WireError::InvalidSignature);
    }
    let res = AuditVoteFrame::decode(&inner[..split]);
    inner.zeroize();
    res
}

/// Seals a `38 B` `AuditConsensusVerdictFrame` + Ed25519 (`64 B`) inside Noise (`102 + 26 = 128 B`).
pub fn sign_and_seal_audit_verdict(
    session: &mut AegisNoiseSession,
    signing_key: &SigningKey,
    verdict: &AuditConsensusVerdictFrame,
    out: &mut [u8],
) -> Result<usize, WireError> {
    let mut inner = [0u8; AuditConsensusVerdictFrame::WIRE_LEN + ED25519_SIG_LEN];
    let pt_len = verdict.encode(&mut inner[..AuditConsensusVerdictFrame::WIRE_LEN])?;
    let mut sig_msg = [0u8; DOMAIN_AUDIT_VERDICT.len() + AuditConsensusVerdictFrame::WIRE_LEN];
    sig_msg[..DOMAIN_AUDIT_VERDICT.len()].copy_from_slice(DOMAIN_AUDIT_VERDICT);
    sig_msg[DOMAIN_AUDIT_VERDICT.len()..].copy_from_slice(&inner[..pt_len]);
    let sig = signing_key.sign(&sig_msg);
    sig_msg.zeroize();

    inner[pt_len..pt_len + ED25519_SIG_LEN].copy_from_slice(&sig.to_bytes());
    let noise_res = session.seal_frame(0, &inner[..pt_len + ED25519_SIG_LEN], out);
    inner.zeroize();
    noise_res
}

/// Opens and verifies BOTH Noise AEAD and Ed25519 signature on a signed `AuditConsensusVerdictFrame`.
pub fn open_and_verify_audit_verdict(
    session: &mut AegisNoiseSession,
    verifying_key: &VerifyingKey,
    frame: &[u8],
) -> Result<AuditConsensusVerdictFrame, WireError> {
    let mut inner = [0u8; 128];
    let (_flags, inner_len) = session.open_frame(frame, &mut inner)?;
    if inner_len != AuditConsensusVerdictFrame::WIRE_LEN + ED25519_SIG_LEN {
        inner.zeroize();
        return Err(WireError::InvalidField);
    }
    let split = AuditConsensusVerdictFrame::WIRE_LEN;
    let sig_bytes: [u8; 64] = inner[split..inner_len]
        .try_into()
        .map_err(|_| WireError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_bytes);

    let mut sig_msg = [0u8; DOMAIN_AUDIT_VERDICT.len() + AuditConsensusVerdictFrame::WIRE_LEN];
    sig_msg[..DOMAIN_AUDIT_VERDICT.len()].copy_from_slice(DOMAIN_AUDIT_VERDICT);
    sig_msg[DOMAIN_AUDIT_VERDICT.len()..].copy_from_slice(&inner[..split]);
    let verified = verifying_key.verify_strict(&sig_msg, &sig);
    sig_msg.zeroize();
    if verified.is_err() {
        inner.zeroize();
        return Err(WireError::InvalidSignature);
    }
    let res = AuditConsensusVerdictFrame::decode(&inner[..split]);
    inner.zeroize();
    res
}
