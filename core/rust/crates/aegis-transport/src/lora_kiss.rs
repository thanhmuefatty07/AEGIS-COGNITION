//! LoRa RNode / KISS serial adapter powered by `serial2-tokio` (`BSD-2-Clause`).
//!
//! Provides exact KISS escaping/unescaping (`FEND=0xC0`, `FESC=0xDB`, `TFEND=0xDC`, `TFESC=0xDD`),
//! RNode parameter frames (frequency, bandwidth, TX power, spreading factor, coding rate, RSSI/SNR
//! telemetry), real `serial2_tokio::SerialPort` async I/O, and deterministic virtual LoRa bus
//! coupled to `PersistedTransportGovernor` and Semtech AN1200.13 Time-on-Air metering.

use crate::adapter::{
    AdapterRealizationMode, LatencyClass, LinkTelemetry, PeerEndpoint, ReceivedFrame,
    RegulatoryProfile, SendReceipt, TransportAdapter, TransportCapabilities, TransportFuture,
};
use crate::error::TransportError;
use crate::governor::{GovernorPolicy, PersistedTransportGovernor};
use aegis_wire_fec::lora_time_on_air_us;
use serial2_tokio::SerialPort;
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::{Mutex, Notify};

pub const KISS_FEND: u8 = 0xC0;
pub const KISS_FESC: u8 = 0xDB;
pub const KISS_TFEND: u8 = 0xDC;
pub const KISS_TFESC: u8 = 0xDD;

pub const RNODE_CMD_DATA: u8 = 0x00;
pub const RNODE_CMD_FREQUENCY: u8 = 0x01;
pub const RNODE_CMD_BANDWIDTH: u8 = 0x02;
pub const RNODE_CMD_TXPOWER: u8 = 0x03;
pub const RNODE_CMD_SF: u8 = 0x04;
pub const RNODE_CMD_CR: u8 = 0x05;
pub const RNODE_CMD_RADIO_STATE: u8 = 0x06;
pub const RNODE_CMD_STAT_RSSI: u8 = 0x23;
pub const RNODE_CMD_STAT_SNR: u8 = 0x24;
pub const RNODE_CMD_READY: u8 = 0x0F;

/// Decoded KISS frame (`port` nibble + `command` nibble + payload).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KissFrame {
    pub port: u8,
    pub command: u8,
    pub payload: Vec<u8>,
}

impl KissFrame {
    pub fn data(payload: Vec<u8>) -> Self {
        Self {
            port: 0,
            command: RNODE_CMD_DATA,
            payload,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.payload.len() * 2 + 4);
        out.push(KISS_FEND);
        let cmd_byte = ((self.port & 0x0F) << 4) | (self.command & 0x0F);
        push_kiss_escaped(&mut out, cmd_byte);
        for &b in &self.payload {
            push_kiss_escaped(&mut out, b);
        }
        out.push(KISS_FEND);
        out
    }
}

#[inline]
fn push_kiss_escaped(out: &mut Vec<u8>, byte: u8) {
    match byte {
        KISS_FEND => {
            out.push(KISS_FESC);
            out.push(KISS_TFEND);
        }
        KISS_FESC => {
            out.push(KISS_FESC);
            out.push(KISS_TFESC);
        }
        _ => out.push(byte),
    }
}

/// Streaming KISS deframer handling fragmented serial chunks and telemetry frames.
#[derive(Default)]
pub struct KissDecoder {
    in_frame: bool,
    escape_next: bool,
    buf: Vec<u8>,
}

impl KissDecoder {
    pub fn push_bytes(&mut self, bytes: &[u8]) -> Result<Vec<KissFrame>, TransportError> {
        let mut frames = Vec::new();
        for &b in bytes {
            if b == KISS_FEND {
                if self.in_frame && !self.buf.is_empty() {
                    let cmd_byte = self.buf[0];
                    frames.push(KissFrame {
                        port: cmd_byte >> 4,
                        command: cmd_byte & 0x0F,
                        payload: self.buf[1..].to_vec(),
                    });
                }
                self.in_frame = true;
                self.escape_next = false;
                self.buf.clear();
                continue;
            }
            if !self.in_frame {
                continue;
            }
            if self.escape_next {
                let unescaped = match b {
                    KISS_TFEND => KISS_FEND,
                    KISS_TFESC => KISS_FESC,
                    _ => {
                        self.in_frame = false;
                        self.buf.clear();
                        return Err(TransportError::InvalidFrame(
                            "invalid KISS escape byte".to_string(),
                        ));
                    }
                };
                self.buf.push(unescaped);
                self.escape_next = false;
            } else if b == KISS_FESC {
                self.escape_next = true;
                continue;
            } else {
                self.buf.push(b);
            }
            if self.buf.len() > 2048 {
                self.in_frame = false;
                self.buf.clear();
                return Err(TransportError::InvalidFrame(
                    "KISS frame exceeds 2048 B bound".to_string(),
                ));
            }
        }
        Ok(frames)
    }
}

/// Builds the RNode KISS initialization sequence (`freq`, `bw`, `txpower`, `sf`, `cr`, `radio on`).
pub fn build_rnode_config_sequence(
    freq_hz: u32,
    bw_hz: u32,
    tx_power_dbm: u8,
    sf: u8,
    cr: u8,
) -> Vec<u8> {
    let mut seq = Vec::new();
    seq.extend_from_slice(
        &KissFrame {
            port: 0,
            command: RNODE_CMD_FREQUENCY,
            payload: freq_hz.to_be_bytes().to_vec(),
        }
        .encode(),
    );
    seq.extend_from_slice(
        &KissFrame {
            port: 0,
            command: RNODE_CMD_BANDWIDTH,
            payload: bw_hz.to_be_bytes().to_vec(),
        }
        .encode(),
    );
    seq.extend_from_slice(
        &KissFrame {
            port: 0,
            command: RNODE_CMD_TXPOWER,
            payload: vec![tx_power_dbm],
        }
        .encode(),
    );
    seq.extend_from_slice(
        &KissFrame {
            port: 0,
            command: RNODE_CMD_SF,
            payload: vec![sf],
        }
        .encode(),
    );
    seq.extend_from_slice(
        &KissFrame {
            port: 0,
            command: RNODE_CMD_CR,
            payload: vec![cr],
        }
        .encode(),
    );
    seq.extend_from_slice(
        &KissFrame {
            port: 0,
            command: RNODE_CMD_RADIO_STATE,
            payload: vec![0x01],
        }
        .encode(),
    );
    seq
}

/// Real serial hardware adapter backed by `serial2-tokio` (`BSD-2-Clause`) + `PersistedTransportGovernor`.
pub struct RNodeSerialAdapter {
    adapter_id: String,
    port: Arc<SerialPort>,
    caps: TransportCapabilities,
    governor: Arc<PersistedTransportGovernor>,
    policy: GovernorPolicy,
    freq_hz: u32,
    bw_hz: u32,
    sf: u8,
    decoder: Mutex<KissDecoder>,
    pending_frames: Mutex<VecDeque<ReceivedFrame>>,
}

impl RNodeSerialAdapter {
    /// Opens an RNode serial device (e.g. `COM5` or `/dev/cu.usbserial-*`) at `baud` and configures RF params.
    #[allow(clippy::too_many_arguments)]
    pub async fn open(
        adapter_id: impl Into<String>,
        port_path: &str,
        baud: u32,
        freq_hz: u32,
        bw_hz: u32,
        sf: u8,
        mtu_bytes: usize,
        governor: Arc<PersistedTransportGovernor>,
        policy: GovernorPolicy,
    ) -> Result<Self, TransportError> {
        let port = SerialPort::open(port_path, baud)?;
        let tx_dbm_u8 = u8::try_from(policy.max_tx_power_dbm.clamp(0, 30)).unwrap_or(14);
        let init_bytes = build_rnode_config_sequence(freq_hz, bw_hz, tx_dbm_u8, sf, 5);
        port.write_all(&init_bytes).await?;
        Ok(Self {
            adapter_id: adapter_id.into(),
            port: Arc::new(port),
            caps: TransportCapabilities {
                transport_class: "lora".to_string(),
                realization_mode: AdapterRealizationMode::Physical,
                mtu_bytes,
                supports_bidirectional: true,
                supports_l2cap_coc: false,
                latency_class: LatencyClass::Seconds,
                tariff_minor_units_per_msg: 0,
                regulatory_profile: policy.regulatory_profile,
                encryption_allowed: policy.regulatory_profile
                    != RegulatoryProfile::UsFccPart97Amateur,
                rx_only: false,
            },
            governor,
            policy,
            freq_hz,
            bw_hz,
            sf,
            decoder: Mutex::new(KissDecoder::default()),
            pending_frames: Mutex::new(VecDeque::new()),
        })
    }
}

impl TransportAdapter for RNodeSerialAdapter {
    fn id(&self) -> &str {
        &self.adapter_id
    }

    fn capabilities(&self) -> &TransportCapabilities {
        &self.caps
    }

    fn airtime_budget_remaining_ms(&self, now_ms: u64) -> TransportFuture<'_, Option<u64>> {
        Box::pin(async move {
            self.governor
                .remaining_airtime_ms(&self.policy, self.freq_hz / 1000, now_ms)
        })
    }

    fn send_frame<'a>(
        &'a self,
        peer: &'a PeerEndpoint,
        frame: &'a [u8],
        now_ms: u64,
    ) -> TransportFuture<'a, SendReceipt> {
        Box::pin(async move {
            peer.validate_pinning_for_schemes(&["lora", "rns", "dtn"])?;
            if frame.len() > self.caps.mtu_bytes {
                return Err(TransportError::MtuExceeded {
                    len: frame.len(),
                    mtu: self.caps.mtu_bytes,
                });
            }
            let sf = peer.sf.unwrap_or(self.sf);
            let bw_hz = match peer.bw_khz {
                Some(k) => k
                    .checked_mul(1000)
                    .ok_or_else(|| TransportError::InvalidEndpoint("bw_khz overflow".into()))?,
                None => self.bw_hz,
            };
            let freq_khz = peer.freq_khz.unwrap_or(self.freq_hz / 1000);
            let tx_power = peer.tx_power_dbm.unwrap_or(self.policy.max_tx_power_dbm);
            let toa_us = lora_time_on_air_us(sf, bw_hz, frame.len())
                .ok_or_else(|| TransportError::InvalidFrame("invalid LoRa SF/BW".to_string()))?;
            let airtime_ms = toa_us.div_ceil(1000);
            self.governor.admit_and_charge(
                &self.policy,
                freq_khz,
                sf,
                bw_hz / 1000,
                tx_power,
                peer.encrypted,
                airtime_ms,
                0,
                now_ms,
            )?;
            let kiss_bytes = KissFrame::data(frame.to_vec()).encode();
            self.port.write_all(&kiss_bytes).await?;
            Ok(SendReceipt {
                adapter_id: self.adapter_id.clone(),
                realization_mode: self.caps.realization_mode,
                bytes_sent: frame.len(),
                airtime_ms,
                cost_minor_units: 0,
                fragments_sent: 1,
            })
        })
    }

    fn recv_frame(&self, timeout_ms: u64) -> TransportFuture<'_, Option<ReceivedFrame>> {
        Box::pin(async move {
            if let Some(frame) = self.pending_frames.lock().await.pop_front() {
                return Ok(Some(frame));
            }
            let dur = tokio::time::Duration::from_millis(timeout_ms.max(1));
            let fut = async {
                let mut buf = [0u8; 512];
                loop {
                    let n = self.port.read(&mut buf).await?;
                    if n == 0 {
                        return Ok(None);
                    }
                    let frames = self.decoder.lock().await.push_bytes(&buf[..n])?;
                    let mut pending = self.pending_frames.lock().await;
                    for f in frames {
                        if f.command == RNODE_CMD_DATA {
                            pending.push_back(ReceivedFrame {
                                peer_id: "rnode-serial".to_string(),
                                payload: f.payload,
                                telemetry: LinkTelemetry {
                                    rssi_dbm: None,
                                    snr_db: None,
                                    lqi: None,
                                    freq_hz: Some(u64::from(self.freq_hz)),
                                    timestamp_ms: 1,
                                },
                            });
                        }
                    }
                    if let Some(first) = pending.pop_front() {
                        return Ok(Some(first));
                    }
                }
            };
            match tokio::time::timeout(dur, fut).await {
                Ok(res) => res,
                Err(_) => Ok(None),
            }
        })
    }
}

type VirtualKissQueue = Arc<Mutex<VecDeque<(String, Vec<u8>, i16, f32, u64)>>>;

#[derive(Clone)]
pub struct VirtualKissBus {
    wire_bytes: VirtualKissQueue,
    notify: Arc<Notify>,
}

pub fn virtual_kiss_pair() -> (VirtualKissBus, VirtualKissBus) {
    (
        VirtualKissBus {
            wire_bytes: Arc::new(Mutex::new(VecDeque::new())),
            notify: Arc::new(Notify::new()),
        },
        VirtualKissBus {
            wire_bytes: Arc::new(Mutex::new(VecDeque::new())),
            notify: Arc::new(Notify::new()),
        },
    )
}

/// Deterministic Stage 0 `SIMULATED` KISS LoRa adapter enforcing exact KISS framing,
/// Semtech AN1200.13 Time-on-Air, and persisted `PersistedTransportGovernor` limits.
pub struct VirtualKissLoraAdapter {
    adapter_id: String,
    caps: TransportCapabilities,
    governor: Arc<PersistedTransportGovernor>,
    policy: GovernorPolicy,
    freq_hz: u32,
    bw_hz: u32,
    sf: u8,
    local_rx: VirtualKissBus,
    remote_tx: VirtualKissBus,
    decoder: Mutex<KissDecoder>,
    pending_frames: Mutex<VecDeque<ReceivedFrame>>,
}

impl VirtualKissLoraAdapter {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        adapter_id: impl Into<String>,
        mtu_bytes: usize,
        freq_hz: u32,
        bw_hz: u32,
        sf: u8,
        governor: Arc<PersistedTransportGovernor>,
        policy: GovernorPolicy,
        local_rx: VirtualKissBus,
        remote_tx: VirtualKissBus,
    ) -> Self {
        Self {
            adapter_id: adapter_id.into(),
            caps: TransportCapabilities {
                transport_class: "lora".to_string(),
                realization_mode: AdapterRealizationMode::Simulated,
                mtu_bytes,
                supports_bidirectional: true,
                supports_l2cap_coc: false,
                latency_class: LatencyClass::Seconds,
                tariff_minor_units_per_msg: 0,
                regulatory_profile: policy.regulatory_profile,
                encryption_allowed: policy.regulatory_profile
                    != RegulatoryProfile::UsFccPart97Amateur,
                rx_only: false,
            },
            governor,
            policy,
            freq_hz,
            bw_hz,
            sf,
            local_rx,
            remote_tx,
            decoder: Mutex::new(KissDecoder::default()),
            pending_frames: Mutex::new(VecDeque::new()),
        }
    }
}

impl TransportAdapter for VirtualKissLoraAdapter {
    fn id(&self) -> &str {
        &self.adapter_id
    }

    fn capabilities(&self) -> &TransportCapabilities {
        &self.caps
    }

    fn airtime_budget_remaining_ms(&self, now_ms: u64) -> TransportFuture<'_, Option<u64>> {
        Box::pin(async move {
            self.governor
                .remaining_airtime_ms(&self.policy, self.freq_hz / 1000, now_ms)
        })
    }

    fn send_frame<'a>(
        &'a self,
        peer: &'a PeerEndpoint,
        frame: &'a [u8],
        now_ms: u64,
    ) -> TransportFuture<'a, SendReceipt> {
        Box::pin(async move {
            peer.validate_pinning_for_schemes(&["lora", "rns", "dtn"])?;
            if frame.len() > self.caps.mtu_bytes {
                return Err(TransportError::MtuExceeded {
                    len: frame.len(),
                    mtu: self.caps.mtu_bytes,
                });
            }
            let sf = peer.sf.unwrap_or(self.sf);
            let bw_hz = match peer.bw_khz {
                Some(k) => k
                    .checked_mul(1000)
                    .ok_or_else(|| TransportError::InvalidEndpoint("bw_khz overflow".into()))?,
                None => self.bw_hz,
            };
            let freq_khz = peer.freq_khz.unwrap_or(self.freq_hz / 1000);
            let tx_power = peer.tx_power_dbm.unwrap_or(self.policy.max_tx_power_dbm);
            let toa_us = lora_time_on_air_us(sf, bw_hz, frame.len())
                .ok_or_else(|| TransportError::InvalidFrame("invalid LoRa SF/BW".to_string()))?;
            let airtime_ms = toa_us.div_ceil(1000);
            self.governor.admit_and_charge(
                &self.policy,
                freq_khz,
                sf,
                bw_hz / 1000,
                tx_power,
                peer.encrypted,
                airtime_ms,
                0,
                now_ms,
            )?;

            let kiss_bytes = KissFrame::data(frame.to_vec()).encode();
            self.remote_tx.wire_bytes.lock().await.push_back((
                peer.peer_id.clone(),
                kiss_bytes,
                -84,
                7.5,
                u64::from(freq_khz) * 1000,
            ));
            self.remote_tx.notify.notify_one();
            Ok(SendReceipt {
                adapter_id: self.adapter_id.clone(),
                realization_mode: self.caps.realization_mode,
                bytes_sent: frame.len(),
                airtime_ms,
                cost_minor_units: 0,
                fragments_sent: 1,
            })
        })
    }

    fn recv_frame(&self, timeout_ms: u64) -> TransportFuture<'_, Option<ReceivedFrame>> {
        Box::pin(async move {
            if let Some(frame) = self.pending_frames.lock().await.pop_front() {
                return Ok(Some(frame));
            }
            let dur = tokio::time::Duration::from_millis(timeout_ms.max(1));
            let fut = async {
                loop {
                    let item = self.local_rx.wire_bytes.lock().await.pop_front();
                    if let Some((peer_id, kiss_bytes, rssi, snr, freq_hz)) = item {
                        let frames = self.decoder.lock().await.push_bytes(&kiss_bytes)?;
                        let mut pending = self.pending_frames.lock().await;
                        for f in frames {
                            if f.command == RNODE_CMD_DATA {
                                pending.push_back(ReceivedFrame {
                                    peer_id: peer_id.clone(),
                                    payload: f.payload,
                                    telemetry: LinkTelemetry {
                                        rssi_dbm: Some(rssi),
                                        snr_db: Some(snr),
                                        lqi: Some(210),
                                        freq_hz: Some(freq_hz),
                                        timestamp_ms: 1,
                                    },
                                });
                            }
                        }
                        if let Some(first) = pending.pop_front() {
                            return Ok(Some(first));
                        }
                        continue;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn virtual_kiss_recv_preserves_coalesced_frames() {
        let (k_a, k_b) = virtual_kiss_pair();
        let gov = Arc::new(PersistedTransportGovernor::open_in_memory().unwrap());
        let adapter = VirtualKissLoraAdapter::new(
            "lora-coalesced",
            255,
            921_400_000,
            125_000,
            9,
            gov,
            GovernorPolicy {
                connection_id: "lora-coalesced".to_string(),
                transport_class: "lora".to_string(),
                regulatory_profile: RegulatoryProfile::VnMicAs923_2,
                max_tx_power_dbm: 14,
                duty_cycle_ppm: 100_000,
                dwell_time_ms_cap: 0,
                tariff_cap_minor_units: None,
                tier2_declaration_id: None,
                coax_interlock_confirmed: false,
            },
            k_a.clone(),
            k_b,
        );
        let mut coalesced = KissFrame::data(b"kiss-one".to_vec()).encode();
        coalesced.extend_from_slice(&KissFrame::data(b"kiss-two".to_vec()).encode());
        k_a.wire_bytes.lock().await.push_back((
            "peer-1".to_string(),
            coalesced,
            -80,
            8.0,
            921_400_000,
        ));
        k_a.notify.notify_one();

        let f1 = adapter.recv_frame(100).await.unwrap().expect("first frame");
        let f2 = adapter
            .recv_frame(100)
            .await
            .unwrap()
            .expect("second coalesced frame");
        assert_eq!(f1.payload, b"kiss-one");
        assert_eq!(f2.payload, b"kiss-two");
    }
}
