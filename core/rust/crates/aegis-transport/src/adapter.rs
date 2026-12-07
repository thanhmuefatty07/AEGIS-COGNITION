//! Core async `TransportAdapter` trait, capability descriptors, and telemetry contracts.

use crate::error::TransportError;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::pin::Pin;

/// Pinned future alias enabling dyn-compatible async `TransportAdapter` dispatch (`Box<dyn TransportAdapter>` / `Arc<dyn TransportAdapter>`).
pub type TransportFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, TransportError>> + Send + 'a>>;

/// Coarse physical latency regime for routing decisions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum LatencyClass {
    LowLatencyMs,
    SubSecond,
    Seconds,
    MinutesToHours,
}

/// Regulatory compliance regime governing TX power, duty cycle, dwell, and encryption rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RegulatoryProfile {
    VnMicAs923_2,
    UsFcc915,
    EuEtsi868,
    UsFccPart97Amateur,
    Ism2400,
    CellularCertified,
    SatIridium,
    WiredSerial,
    LabCoaxOnly,
}

impl RegulatoryProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VnMicAs923_2 => "VN_MIC_AS923_2",
            Self::UsFcc915 => "US_FCC_915",
            Self::EuEtsi868 => "EU_ETSI_868",
            Self::UsFccPart97Amateur => "US_FCC_PART97_AMATEUR",
            Self::Ism2400 => "ISM_2400",
            Self::CellularCertified => "CELLULAR_CERTIFIED",
            Self::SatIridium => "SAT_IRIDIUM",
            Self::WiredSerial => "WIRED_SERIAL",
            Self::LabCoaxOnly => "LAB_COAX_ONLY",
        }
    }
}

/// Explicit truth-labeling for every adapter's transport realization boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AdapterRealizationMode {
    /// Deterministic in-memory virtual bus or synthetic RF simulation (no hardware/OS I/O).
    Simulated,
    /// OS kernel loopback socket (`127.0.0.1` / `::1`) without external RF hardware.
    Loopback,
    /// Real OS serial/hardware/radio/Aqua-UDS/external-network interface.
    Physical,
}

impl AdapterRealizationMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Simulated => "SIMULATED",
            Self::Loopback => "LOOPBACK",
            Self::Physical => "PHYSICAL",
        }
    }
}

/// Static & physical capability advertisement of an adapter instance.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TransportCapabilities {
    pub transport_class: String,
    pub realization_mode: AdapterRealizationMode,
    pub mtu_bytes: usize,
    pub supports_bidirectional: bool,
    pub supports_l2cap_coc: bool,
    pub latency_class: LatencyClass,
    pub tariff_minor_units_per_msg: u64,
    pub regulatory_profile: RegulatoryProfile,
    pub encryption_allowed: bool,
    pub rx_only: bool,
}

/// Target peer addressing and RF transmission metadata for one frame send.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerEndpoint {
    pub peer_id: String,
    pub uri: String,
    pub pinned_pubkey_hex: Option<String>,
    pub pairing_xx_enrolled: bool,
    pub freq_khz: Option<u32>,
    pub sf: Option<u8>,
    pub bw_khz: Option<u32>,
    pub tx_power_dbm: Option<i32>,
    pub encrypted: bool,
    pub data_class: String,
}

impl PeerEndpoint {
    /// Parses pinned 32/64-hex peer key from canonical URI suffix and rejects unpinned wireless endpoints
    /// unless explicitly marked `pairing_xx_enrolled = true`.
    pub fn validate_pinning(&self) -> Result<(), TransportError> {
        let Some((_scheme, authority)) = self.uri.split_once("://") else {
            return Err(TransportError::InvalidEndpoint(
                "missing URI scheme".to_string(),
            ));
        };
        if authority.is_empty()
            || authority.contains('?')
            || authority.contains('#')
            || authority.contains('@')
        {
            return Err(TransportError::InvalidEndpoint(
                "disallowed URI authority/query/fragment".to_string(),
            ));
        }
        let last = authority.rsplit('/').next().unwrap_or_default();
        let valid_hex = matches!(last.len(), 32 | 64)
            && last.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !valid_hex && !(self.pairing_xx_enrolled && last == "pairing-xx") {
            return Err(TransportError::PeerNotPinned);
        }
        if let Some(pinned) = &self.pinned_pubkey_hex
            && valid_hex
            && pinned != last
        {
            return Err(TransportError::InvalidEndpoint(
                "pinned_pubkey_hex mismatch with URI".to_string(),
            ));
        }
        Ok(())
    }

    /// Validates pinning and ensures the endpoint URI scheme is in `allowed_schemes`.
    pub fn validate_pinning_for_schemes(
        &self,
        allowed_schemes: &[&str],
    ) -> Result<(), TransportError> {
        self.validate_pinning()?;
        let scheme = self
            .uri
            .split_once("://")
            .map(|(s, _)| s)
            .unwrap_or_default();
        if !allowed_schemes.contains(&scheme) {
            return Err(TransportError::InvalidEndpoint(format!(
                "disallowed URI scheme `{scheme}` for transport adapter"
            )));
        }
        Ok(())
    }
}

/// Physical link quality telemetry captured upon frame reception.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LinkTelemetry {
    pub rssi_dbm: Option<i16>,
    pub snr_db: Option<f32>,
    pub lqi: Option<u8>,
    pub freq_hz: Option<u64>,
    pub timestamp_ms: u64,
}

/// Receipt emitted after successful adapter transmission.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SendReceipt {
    pub adapter_id: String,
    pub realization_mode: AdapterRealizationMode,
    pub bytes_sent: usize,
    pub airtime_ms: u64,
    pub cost_minor_units: u64,
    pub fragments_sent: usize,
}

/// Frame delivered by `TransportAdapter::recv_frame`.
#[derive(Clone, Debug, PartialEq)]
pub struct ReceivedFrame {
    pub peer_id: String,
    pub payload: Vec<u8>,
    pub telemetry: LinkTelemetry,
}

/// Unified asynchronous multi-transport interface replacing host-local IPC at network/RF boundaries.
pub trait TransportAdapter: Send + Sync {
    fn id(&self) -> &str;
    fn capabilities(&self) -> &TransportCapabilities;
    fn airtime_budget_remaining_ms(&self, now_ms: u64) -> TransportFuture<'_, Option<u64>>;
    fn send_frame<'a>(
        &'a self,
        peer: &'a PeerEndpoint,
        frame: &'a [u8],
        deadline_ms: u64,
    ) -> TransportFuture<'a, SendReceipt>;
    fn recv_frame(&self, timeout_ms: u64) -> TransportFuture<'_, Option<ReceivedFrame>>;
}
