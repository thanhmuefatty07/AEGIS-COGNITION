//! Air-gap optical animated RaptorQ QR & RS-232 serial adapters (`serial2-tokio`).

use crate::adapter::{
    AdapterRealizationMode, LatencyClass, LinkTelemetry, PeerEndpoint, ReceivedFrame,
    RegulatoryProfile, SendReceipt, TransportAdapter, TransportCapabilities, TransportFuture,
};
use crate::error::TransportError;
use aegis_wire_fec::{
    FountainBlockCodec, FountainSymbol, gsm7_base85_decode, gsm7_base85_encode,
    gsm7_base85_encoded_len,
};
use serial2_tokio::SerialPort;
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::{Mutex, Notify};

pub const OPTICAL_FRAME_MAGIC: &[u8; 4] = b"AGQ1";

fn gsm7_armor_vec(raw: &[u8]) -> Result<Vec<u8>, TransportError> {
    let mut out = vec![0u8; gsm7_base85_encoded_len(raw.len())];
    let n = gsm7_base85_encode(raw, &mut out)?;
    out.truncate(n);
    Ok(out)
}

fn gsm7_unarmor_vec(armored: &[u8]) -> Result<Vec<u8>, TransportError> {
    let rem = armored.len() % 5;
    let max_out = (armored.len() / 5) * 4 + rem.saturating_sub(1);
    let mut out = vec![0u8; max_out.max(1)];
    let n = gsm7_base85_decode(armored, &mut out)?;
    out.truncate(n);
    Ok(out)
}

async fn read_port_exact(port: &SerialPort, buf: &mut [u8]) -> std::io::Result<()> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let n = port.read(&mut buf[offset..]).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "serial port closed mid-frame",
            ));
        }
        offset += n;
    }
    Ok(())
}

/// Encodes an arbitrary air-gap artifact (`@patch:`/`@art:`) into animated QR-friendly ASCII fountain frames.
///
/// Each QR frame carries `"AGQ1:" || GSM7-Base85([FountainSymbol || BLAKE3-32 integrity tag])`
/// so a camera/scanner recovers exact original bytes even if up to `repair_frames` QR frames are missed.
pub fn encode_optical_raptorq_qr_frames(
    payload: &[u8],
    symbol_size: usize,
    repair_frames: usize,
) -> Result<Vec<String>, TransportError> {
    let symbols = FountainBlockCodec::encode_with_repairs(payload, symbol_size, repair_frames)?;
    let mut frames = Vec::with_capacity(symbols.len());
    for sym in symbols {
        let mut raw = sym.to_bytes();
        let tag = blake3::hash(&raw);
        raw.extend_from_slice(&tag.as_bytes()[..4]);
        let armored = gsm7_armor_vec(&raw)?;
        let mut s = String::from("AGQ1:");
        s.push_str(
            std::str::from_utf8(&armored)
                .map_err(|e| TransportError::InvalidFrame(e.to_string()))?,
        );
        frames.push(s);
    }
    Ok(frames)
}

/// Decodes an unordered/lossy subset of scanned optical QR frames back into original payload bytes.
pub fn decode_optical_raptorq_qr_frames(qr_frames: &[String]) -> Result<Vec<u8>, TransportError> {
    let mut symbols = Vec::with_capacity(qr_frames.len());
    for frame in qr_frames {
        let body = frame.strip_prefix("AGQ1:").ok_or_else(|| {
            TransportError::InvalidFrame("missing AGQ1: optical header".to_string())
        })?;
        let raw = gsm7_unarmor_vec(body.as_bytes())?;
        if raw.len() < 16 {
            return Err(TransportError::InvalidFrame(
                "truncated optical QR frame".to_string(),
            ));
        }
        let split = raw.len() - 4;
        let expected_hash = blake3::hash(&raw[..split]);
        if raw[split..] != expected_hash.as_bytes()[..4] {
            return Err(TransportError::InvalidFrame(
                "optical QR BLAKE3-32 tag mismatch".to_string(),
            ));
        }
        symbols.push(FountainSymbol::from_bytes(&raw[..split])?);
    }
    Ok(FountainBlockCodec::decode(&symbols)?)
}

/// Real RS-232 wired serial adapter powered by `serial2-tokio` (`BSD-2-Clause`).
pub struct Rs232SerialAdapter {
    adapter_id: String,
    port: Arc<SerialPort>,
    caps: TransportCapabilities,
}

impl Rs232SerialAdapter {
    pub fn open(
        adapter_id: impl Into<String>,
        port_path: &str,
        baud: u32,
    ) -> Result<Self, TransportError> {
        let port = SerialPort::open(port_path, baud)?;
        Ok(Self {
            adapter_id: adapter_id.into(),
            port: Arc::new(port),
            caps: TransportCapabilities {
                transport_class: "serial".to_string(),
                realization_mode: AdapterRealizationMode::Physical,
                mtu_bytes: 4096,
                supports_bidirectional: true,
                supports_l2cap_coc: false,
                latency_class: LatencyClass::LowLatencyMs,
                tariff_minor_units_per_msg: 0,
                regulatory_profile: RegulatoryProfile::WiredSerial,
                encryption_allowed: true,
                rx_only: false,
            },
        })
    }
}

impl TransportAdapter for Rs232SerialAdapter {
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
        _deadline_ms: u64,
    ) -> TransportFuture<'a, SendReceipt> {
        Box::pin(async move {
            peer.validate_pinning_for_schemes(&["serial", "optical", "dtn"])?;
            if frame.len() > self.caps.mtu_bytes {
                return Err(TransportError::MtuExceeded {
                    len: frame.len(),
                    mtu: self.caps.mtu_bytes,
                });
            }
            let mut framed = Vec::with_capacity(4 + frame.len());
            framed.extend_from_slice(&(frame.len() as u32).to_be_bytes());
            framed.extend_from_slice(frame);
            self.port.write_all(&framed).await?;
            Ok(SendReceipt {
                adapter_id: self.adapter_id.clone(),
                realization_mode: self.caps.realization_mode,
                bytes_sent: frame.len(),
                airtime_ms: 0,
                cost_minor_units: 0,
                fragments_sent: 1,
            })
        })
    }

    fn recv_frame(&self, timeout_ms: u64) -> TransportFuture<'_, Option<ReceivedFrame>> {
        Box::pin(async move {
            let dur = tokio::time::Duration::from_millis(timeout_ms.max(1));
            let fut = async {
                let mut len_buf = [0u8; 4];
                read_port_exact(&self.port, &mut len_buf).await?;
                let len = u32::from_be_bytes(len_buf) as usize;
                if len == 0 || len > self.caps.mtu_bytes {
                    return Err(TransportError::InvalidFrame(
                        "invalid RS-232 frame length".to_string(),
                    ));
                }
                let mut payload = vec![0u8; len];
                read_port_exact(&self.port, &mut payload).await?;
                Ok(Some(ReceivedFrame {
                    peer_id: "rs232".to_string(),
                    payload,
                    telemetry: LinkTelemetry {
                        rssi_dbm: None,
                        snr_db: None,
                        lqi: None,
                        freq_hz: None,
                        timestamp_ms: 1,
                    },
                }))
            };
            match tokio::time::timeout(dur, fut).await {
                Ok(res) => res,
                Err(_) => Ok(None),
            }
        })
    }
}

type OpticalQrQueue = Arc<Mutex<VecDeque<(String, Vec<String>)>>>;

/// Deterministic virtual optical QR air-gap channel for Stage 0 testing.
#[derive(Clone)]
pub struct VirtualOpticalQrBus {
    frames: OpticalQrQueue,
    notify: Arc<Notify>,
}

pub fn virtual_optical_pair() -> (VirtualOpticalQrBus, VirtualOpticalQrBus) {
    (
        VirtualOpticalQrBus {
            frames: Arc::new(Mutex::new(VecDeque::new())),
            notify: Arc::new(Notify::new()),
        },
        VirtualOpticalQrBus {
            frames: Arc::new(Mutex::new(VecDeque::new())),
            notify: Arc::new(Notify::new()),
        },
    )
}

pub struct OpticalQrAdapter {
    adapter_id: String,
    caps: TransportCapabilities,
    local_rx: VirtualOpticalQrBus,
    remote_tx: VirtualOpticalQrBus,
}

impl OpticalQrAdapter {
    pub fn new_virtual(
        adapter_id: impl Into<String>,
        local_rx: VirtualOpticalQrBus,
        remote_tx: VirtualOpticalQrBus,
    ) -> Self {
        Self {
            adapter_id: adapter_id.into(),
            caps: TransportCapabilities {
                transport_class: "serial".to_string(),
                realization_mode: AdapterRealizationMode::Simulated,
                mtu_bytes: 16_384,
                supports_bidirectional: false,
                supports_l2cap_coc: false,
                latency_class: LatencyClass::Seconds,
                tariff_minor_units_per_msg: 0,
                regulatory_profile: RegulatoryProfile::WiredSerial,
                encryption_allowed: true,
                rx_only: false,
            },
            local_rx,
            remote_tx,
        }
    }
}

impl TransportAdapter for OpticalQrAdapter {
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
        _deadline_ms: u64,
    ) -> TransportFuture<'a, SendReceipt> {
        Box::pin(async move {
            peer.validate_pinning_for_schemes(&["serial", "optical", "dtn"])?;
            let qr_frames = encode_optical_raptorq_qr_frames(frame, 128, 4)?;
            let count = qr_frames.len();
            self.remote_tx
                .frames
                .lock()
                .await
                .push_back((peer.peer_id.clone(), qr_frames));
            self.remote_tx.notify.notify_one();
            Ok(SendReceipt {
                adapter_id: self.adapter_id.clone(),
                realization_mode: self.caps.realization_mode,
                bytes_sent: frame.len(),
                airtime_ms: 0,
                cost_minor_units: 0,
                fragments_sent: count,
            })
        })
    }

    fn recv_frame(&self, timeout_ms: u64) -> TransportFuture<'_, Option<ReceivedFrame>> {
        Box::pin(async move {
            let dur = tokio::time::Duration::from_millis(timeout_ms.max(1));
            let fut = async {
                loop {
                    let next = self.local_rx.frames.lock().await.pop_front();
                    if let Some((peer_id, qr_frames)) = next {
                        let payload = decode_optical_raptorq_qr_frames(&qr_frames)?;
                        return Ok(Some(ReceivedFrame {
                            peer_id,
                            payload,
                            telemetry: LinkTelemetry {
                                rssi_dbm: None,
                                snr_db: None,
                                lqi: Some(255),
                                freq_hz: None,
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
