//! Iridium Short Burst Data (SBD 9603N / 9602 / 9523) LEO satellite adapter (`AT+SBDWB` / `AT+SBDIX`).
//!
//! Enforces `340 B` Mobile-Originated (MO) and `270 B` Mobile-Terminated (MT) MTU ceilings,
//! computes exact 2-byte big-endian SBDWB checksums, parses `+SBDIX` gateway session status,
//! and debits minor-currency satellite tariffs via `PersistedTransportGovernor`.

use crate::adapter::{
    AdapterRealizationMode, LatencyClass, LinkTelemetry, PeerEndpoint, ReceivedFrame,
    RegulatoryProfile, SendReceipt, TransportAdapter, TransportCapabilities, TransportFuture,
};
use crate::error::TransportError;
use crate::governor::{GovernorPolicy, PersistedTransportGovernor};
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::{Mutex, Notify};

pub const IRIDIUM_SBD_MO_MAX_BYTES: usize = 340;
pub const IRIDIUM_SBD_MT_MAX_BYTES: usize = 270;

/// Computes the 2-byte Iridium `AT+SBDWB` big-endian additive checksum (`sum(bytes) & 0xFFFF`).
#[inline]
pub fn sbdwb_checksum(payload: &[u8]) -> [u8; 2] {
    let sum: u32 = payload.iter().map(|&b| u32::from(b)).sum();
    ((sum & 0xFFFF) as u16).to_be_bytes()
}

/// Formats `AT+SBDWB=<len>\r` and returns the binary payload + 2-byte big-endian checksum.
pub fn build_sbdwb_command(payload: &[u8]) -> Result<(String, Vec<u8>), TransportError> {
    if payload.is_empty() || payload.len() > IRIDIUM_SBD_MO_MAX_BYTES {
        return Err(TransportError::MtuExceeded {
            len: payload.len(),
            mtu: IRIDIUM_SBD_MO_MAX_BYTES,
        });
    }
    let cmd = format!("AT+SBDWB={}\r", payload.len());
    let mut binary = Vec::with_capacity(payload.len() + 2);
    binary.extend_from_slice(payload);
    binary.extend_from_slice(&sbdwb_checksum(payload));
    Ok((cmd, binary))
}

/// Parsed `+SBDIX: <MO_status>, <MOMSN>, <MT_status>, <MTMSN>, <MT_length>, <MT_queued>` response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SbdixResponse {
    pub mo_status: u8,
    pub momsn: u16,
    pub mt_status: u8,
    pub mtmsn: u16,
    pub mt_length: u16,
    pub mt_queued: u16,
}

impl SbdixResponse {
    pub fn parse(line: &str) -> Result<Self, TransportError> {
        let rest = line
            .trim()
            .strip_prefix("+SBDIX:")
            .ok_or_else(|| TransportError::InvalidFrame("expected +SBDIX: prefix".to_string()))?;
        let parts: Vec<&str> = rest.split(',').map(str::trim).collect();
        if parts.len() != 6 {
            return Err(TransportError::InvalidFrame(
                "+SBDIX requires 6 fields".to_string(),
            ));
        }
        Ok(Self {
            mo_status: parts[0]
                .parse()
                .map_err(|_| TransportError::InvalidFrame("invalid mo_status".to_string()))?,
            momsn: parts[1]
                .parse()
                .map_err(|_| TransportError::InvalidFrame("invalid momsn".to_string()))?,
            mt_status: parts[2]
                .parse()
                .map_err(|_| TransportError::InvalidFrame("invalid mt_status".to_string()))?,
            mtmsn: parts[3]
                .parse()
                .map_err(|_| TransportError::InvalidFrame("invalid mtmsn".to_string()))?,
            mt_length: parts[4]
                .parse()
                .map_err(|_| TransportError::InvalidFrame("invalid mt_length".to_string()))?,
            mt_queued: parts[5]
                .parse()
                .map_err(|_| TransportError::InvalidFrame("invalid mt_queued".to_string()))?,
        })
    }

    #[inline]
    pub const fn mo_succeeded(self) -> bool {
        self.mo_status <= 4
    }
}

type IridiumInbox = Arc<Mutex<VecDeque<(String, Vec<u8>)>>>;

#[derive(Clone)]
pub struct VirtualIridiumModem {
    inbox: IridiumInbox,
    notify: Arc<Notify>,
}

pub fn virtual_iridium_pair() -> (VirtualIridiumModem, VirtualIridiumModem) {
    (
        VirtualIridiumModem {
            inbox: Arc::new(Mutex::new(VecDeque::new())),
            notify: Arc::new(Notify::new()),
        },
        VirtualIridiumModem {
            inbox: Arc::new(Mutex::new(VecDeque::new())),
            notify: Arc::new(Notify::new()),
        },
    )
}

/// Iridium SBD `TransportAdapter` enforcing 340B MO / 270B MT limits and satellite tariff caps.
pub struct IridiumSbdAdapter {
    adapter_id: String,
    caps: TransportCapabilities,
    governor: Arc<PersistedTransportGovernor>,
    policy: GovernorPolicy,
    cost_per_burst_minor: u64,
    local_rx: VirtualIridiumModem,
    remote_tx: VirtualIridiumModem,
}

impl IridiumSbdAdapter {
    pub fn new_virtual(
        adapter_id: impl Into<String>,
        cost_per_burst_minor: u64,
        governor: Arc<PersistedTransportGovernor>,
        policy: GovernorPolicy,
        local_rx: VirtualIridiumModem,
        remote_tx: VirtualIridiumModem,
    ) -> Self {
        Self {
            adapter_id: adapter_id.into(),
            caps: TransportCapabilities {
                transport_class: "sbd".to_string(),
                realization_mode: AdapterRealizationMode::Simulated,
                mtu_bytes: IRIDIUM_SBD_MT_MAX_BYTES,
                supports_bidirectional: true,
                supports_l2cap_coc: false,
                latency_class: LatencyClass::Seconds,
                tariff_minor_units_per_msg: cost_per_burst_minor,
                regulatory_profile: RegulatoryProfile::SatIridium,
                encryption_allowed: true,
                rx_only: false,
            },
            governor,
            policy,
            cost_per_burst_minor,
            local_rx,
            remote_tx,
        }
    }
}

impl TransportAdapter for IridiumSbdAdapter {
    fn id(&self) -> &str {
        &self.adapter_id
    }

    fn capabilities(&self) -> &TransportCapabilities {
        &self.caps
    }

    fn airtime_budget_remaining_ms(&self, _now_ms: u64) -> TransportFuture<'_, Option<u64>> {
        Box::pin(async { Ok(None) })
    }

    fn send_frame<'a>(
        &'a self,
        peer: &'a PeerEndpoint,
        frame: &'a [u8],
        now_ms: u64,
    ) -> TransportFuture<'a, SendReceipt> {
        Box::pin(async move {
            peer.validate_pinning_for_schemes(&["sbd", "dtn"])?;
            let (_cmd, binary_with_cksum) = build_sbdwb_command(frame)?;
            self.governor.admit_and_charge(
                &self.policy,
                1_621_000,
                7,
                125,
                32,
                peer.encrypted,
                0,
                self.cost_per_burst_minor,
                now_ms,
            )?;
            self.remote_tx
                .inbox
                .lock()
                .await
                .push_back((peer.peer_id.clone(), binary_with_cksum));
            self.remote_tx.notify.notify_one();
            Ok(SendReceipt {
                adapter_id: self.adapter_id.clone(),
                realization_mode: self.caps.realization_mode,
                bytes_sent: frame.len(),
                airtime_ms: 0,
                cost_minor_units: self.cost_per_burst_minor,
                fragments_sent: 1,
            })
        })
    }

    fn recv_frame(&self, timeout_ms: u64) -> TransportFuture<'_, Option<ReceivedFrame>> {
        Box::pin(async move {
            let dur = tokio::time::Duration::from_millis(timeout_ms.max(1));
            let fut = async {
                loop {
                    let item = self.local_rx.inbox.lock().await.pop_front();
                    if let Some((peer_id, raw_with_cksum)) = item {
                        if raw_with_cksum.len() < 3 {
                            return Err(TransportError::InvalidFrame(
                                "truncated SBDWB frame".to_string(),
                            ));
                        }
                        let split = raw_with_cksum.len() - 2;
                        let payload = &raw_with_cksum[..split];
                        if sbdwb_checksum(payload) != raw_with_cksum[split..] {
                            return Err(TransportError::InvalidFrame(
                                "SBDWB checksum mismatch".to_string(),
                            ));
                        }
                        return Ok(Some(ReceivedFrame {
                            peer_id,
                            payload: payload.to_vec(),
                            telemetry: LinkTelemetry {
                                rssi_dbm: Some(-106),
                                snr_db: Some(12.0),
                                lqi: None,
                                freq_hz: Some(1_621_250_000),
                                timestamp_ms: 1,
                            },
                        }));
                    }
                    self.local_rx.notify.notified().await;
                }
            };
            match tokio::time::timeout(dur, fut).await {
                Ok(res) => res,
                Err(_) => Ok(None),
            }
        })
    }
}
