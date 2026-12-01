//! Unified fail-closed error model for `aegis-transport`.

use aegis_wire_fec::WireError;
use thiserror::Error;

/// Error taxonomy across transport adapters, regulatory/tariff governors, mesh routing, and DTN queues.
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("invalid endpoint URI or address: {0}")]
    InvalidEndpoint(String),
    #[error(
        "peer endpoint lacks required pinned 32/64-hex static pubkey (unless enrolled in PAIRING_XX)"
    )]
    PeerNotPinned,
    #[error("invalid or malformed transport frame: {0}")]
    InvalidFrame(String),
    #[error("wire/FEC codec error: {0}")]
    Wire(#[from] WireError),
    #[error("regulatory domain blocked transmission: {0}")]
    RegulatoryBlocked(String),
    #[error("persisted airtime or tariff budget exhausted: {0}")]
    BudgetExhausted(String),
    #[error("partition fail-closed safety paused side-effecting payload")]
    PartitionPausesSideEffects,
    #[error("transport capability unsupported on host OS: {0}")]
    UnsupportedOnPlatform(&'static str),
    #[error("SDR TX blocked by RX-only / LAB_COAX_ONLY interlock: {0}")]
    SdrTxInterlockDenied(&'static str),
    #[error("payload exceeds transport MTU ({len} > {mtu})")]
    MtuExceeded { len: usize, mtu: usize },
    #[error("adapter disconnected or unavailable: {0}")]
    Unavailable(String),
    #[error("transport operation timed out")]
    Timeout,
    #[error("SQLite governor/DTN persistence error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("CBOR codec error: {0}")]
    Cbor(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
