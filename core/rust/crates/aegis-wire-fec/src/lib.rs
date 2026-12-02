//! `aegis-wire-fec`: `#![no_std]` binary wire protocol (`AIP-v2-BIN`), Noise IK/XX,
//! Ed25519 non-repudiable audit auth, systematic GF(256) Reed-Solomon, RaptorQ fountain FEC,
//! GSM-7 Base85 SMS armor, and deterministic Gilbert-Elliott channel simulation.

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod channel_sim;
pub mod codec;
pub mod crypto;
pub mod error;
#[cfg(feature = "alloc")]
pub mod fec_fountain;
pub mod fec_rs;
pub mod gsm7;

pub use channel_sim::{DeterministicRng, GilbertElliottChannel, lora_time_on_air_us};
#[cfg(feature = "alloc")]
pub use codec::FullEnvelopeRecord;
pub use codec::{
    AipKind, AuditConsensusVerdictFrame, AuditVerdictStatus, AuditVoteFrame, ChallengeSeverity,
    CompactFindingRef, CompactHandle, CompactMetricDelta, CompactTaskFrame, HandleKind,
    HeartbeatFrame, MAX_AIP_WIRE_BYTES, MsgType, TaskStatus, TeamBoardDeltaFrame,
    TeamBoardDeltaTask, resource_hash_u64, short_id_u16, short_id_u32,
};
#[cfg(feature = "std")]
pub use crypto::OsNoiseEntropy;
#[cfg(feature = "alloc")]
pub use crypto::bridged_crypto_resolver;
pub use crypto::{
    AEAD_TAG_LEN, AEGIS_NOISE_IK_PATTERN, AEGIS_NOISE_XX_PATTERN, AegisNoiseHandshake,
    AegisNoiseSession, ED25519_SIG_LEN, FLAG_EXTENDED_LEN, FLAG_FEC, FLAG_FRAG, FLAG_NOISE_HS,
    FRAME_VERSION_2, NoiseEntropy, NoiseMode, ReplayWindow64, SeededNoiseEntropy, StaticKeypair,
    TRANSPORT_HEADER_LEN_LONG, TRANSPORT_HEADER_LEN_SHORT, WireFrameHeader,
    open_and_verify_audit_verdict, open_and_verify_audit_vote, sign_and_seal_audit_verdict,
    sign_and_seal_audit_vote,
};
pub use error::WireError;
#[cfg(feature = "raptorq-fec")]
pub use fec_fountain::rfc6330::{decode_raptorq, encode_raptorq};
#[cfg(feature = "alloc")]
pub use fec_fountain::{FountainBlockCodec, FountainSymbol};
pub use fec_rs::{
    RS_MAX_CODEWORD_BYTES, RS_MAX_NSYM, gf256_div, gf256_inv, gf256_mul, gf256_pow,
    rs_decode_in_place, rs_encode, rs_erasure_encode_shards, rs_erasure_reconstruct_shards,
};
pub use gsm7::{
    SMS_BINARY_MAX_BYTES, SMS_GSM7_MAX_SEPTETS, SMS_UDH_CONCAT_BYTES, gsm7_base85_decode,
    gsm7_base85_encode, gsm7_base85_encoded_len, gsm7_septet_count, is_gsm7_basic_septet,
};
pub use heapless::Vec as WireVec;
