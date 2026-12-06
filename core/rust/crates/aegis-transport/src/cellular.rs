//! Cellular AT SMS PDU (`DCS=0x04` 8-bit binary & GSM-7 Base85 fallback) and NB-IoT Noise-over-UDP adapters.
//!
//! - Binary SMS PDU (`3GPP TS 23.040`, `DCS=0x04`): up to `140 B` raw payload per single SMS
//!   (fits 100B `RS(100,80)` task delegation AND 129B Ed25519 `AuditVote` in 1 segment).
//! - GSM-7 Base85 fallback (`AT+CMGF=1`): `<= 160` single-septet ASCII chars for MVNOs that strip `DCS=0x04`.
//! - NB-IoT / LTE-M UDP adapter: 0-RTT Noise IK frames over `tokio::net::UdpSocket` (eliminating DTLS round-trips).
//! - Minor-currency tariff enforcement via `PersistedTransportGovernor`.

use crate::adapter::{
    AdapterRealizationMode, LatencyClass, LinkTelemetry, PeerEndpoint, ReceivedFrame,
    RegulatoryProfile, SendReceipt, TransportAdapter, TransportCapabilities, TransportFuture,
};
use crate::error::TransportError;
use crate::governor::{GovernorPolicy, PersistedTransportGovernor};
use aegis_wire_fec::{
    SMS_BINARY_MAX_BYTES, SMS_GSM7_MAX_SEPTETS, gsm7_base85_decode, gsm7_base85_encode,
    gsm7_septet_count,
};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Notify};

/// Encodes a 3GPP TS 23.040 SMS-SUBMIT binary PDU (`SCA=0x00`, `TP-MTI=0x01`, `DCS=0x04`, up to 140 B TP-UD).
///
/// Returns `(tpdu_len_bytes, uppercase_hex_pdu)` ready for `AT+CMGS=<tpdu_len_bytes>`.
pub fn encode_sms_submit_binary_pdu(
    recipient_e164: &str,
    payload: &[u8],
) -> Result<(usize, String), TransportError> {
    if payload.is_empty() || payload.len() > SMS_BINARY_MAX_BYTES {
        return Err(TransportError::MtuExceeded {
            len: payload.len(),
            mtu: SMS_BINARY_MAX_BYTES,
        });
    }
    let digits_str = recipient_e164.strip_prefix('+').unwrap_or(recipient_e164);
    if !(3..=16).contains(&digits_str.len()) || !digits_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TransportError::InvalidEndpoint(
            "invalid E.164 SMS destination".to_string(),
        ));
    }
    let ton_npi = if recipient_e164.starts_with('+') {
        0x91u8
    } else {
        0x81u8
    };

    let mut tpdu = Vec::with_capacity(10 + digits_str.len().div_ceil(2) + payload.len());
    tpdu.push(0x01); // TP-MTI = SMS-SUBMIT, no UDH
    tpdu.push(0x00); // TP-MR
    tpdu.push(digits_str.len() as u8);
    tpdu.push(ton_npi);
    let digit_bytes = digits_str.as_bytes();
    let mut i = 0usize;
    while i < digit_bytes.len() {
        let lo = digit_bytes[i] - b'0';
        let hi = if i + 1 < digit_bytes.len() {
            digit_bytes[i + 1] - b'0'
        } else {
            0x0F
        };
        tpdu.push((hi << 4) | lo);
        i += 2;
    }
    tpdu.push(0x00); // TP-PID = default
    tpdu.push(0x04); // TP-DCS = 8-bit binary data
    tpdu.push(payload.len() as u8);
    tpdu.extend_from_slice(payload);

    let tpdu_len = tpdu.len();
    let mut pdu = String::with_capacity(2 + tpdu_len * 2);
    pdu.push_str("00"); // Use modem's stored SMSC
    for b in tpdu {
        use std::fmt::Write;
        let _ = write!(&mut pdu, "{b:02X}");
    }
    Ok((tpdu_len, pdu))
}

/// Decodes a 3GPP TS 23.040 SMS-SUBMIT binary PDU (`DCS=0x04`) back into `(recipient, payload)`.
pub fn decode_sms_submit_binary_pdu(pdu_hex: &str) -> Result<(String, Vec<u8>), TransportError> {
    if !pdu_hex.len().is_multiple_of(2) || pdu_hex.len() < 16 {
        return Err(TransportError::InvalidFrame(
            "SMS PDU hex length invalid".to_string(),
        ));
    }
    let bytes: Vec<u8> = (0..pdu_hex.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&pdu_hex[i..i + 2], 16)
                .map_err(|_| TransportError::InvalidFrame("invalid SMS PDU hex".to_string()))
        })
        .collect::<Result<_, _>>()?;
    let sca_len = bytes[0] as usize;
    let mut idx = 1 + sca_len;
    if idx + 4 >= bytes.len() {
        return Err(TransportError::InvalidFrame(
            "truncated SMS TPDU".to_string(),
        ));
    }
    let _mti = bytes[idx];
    let _mr = bytes[idx + 1];
    let da_digits = bytes[idx + 2] as usize;
    let ton_npi = bytes[idx + 3];
    idx += 4;
    let da_octets = da_digits.div_ceil(2);
    if idx + da_octets + 3 > bytes.len() {
        return Err(TransportError::InvalidFrame(
            "truncated SMS destination address".to_string(),
        ));
    }
    let mut addr = String::new();
    if ton_npi == 0x91 {
        addr.push('+');
    }
    for &b in &bytes[idx..idx + da_octets] {
        let lo = b & 0x0F;
        let hi = (b >> 4) & 0x0F;
        if lo <= 9 {
            addr.push((b'0' + lo) as char);
        }
        if hi <= 9 && addr.trim_start_matches('+').len() < da_digits {
            addr.push((b'0' + hi) as char);
        }
    }
    idx += da_octets;
    let _pid = bytes[idx];
    let dcs = bytes[idx + 1];
    if dcs != 0x04 {
        return Err(TransportError::InvalidFrame(format!(
            "expected DCS=0x04, got 0x{dcs:02X}"
        )));
    }
    let udl = bytes[idx + 2] as usize;
    idx += 3;
    if idx + udl != bytes.len() {
        return Err(TransportError::InvalidFrame(
            "SMS TP-UDL mismatch".to_string(),
        ));
    }
    Ok((addr, bytes[idx..].to_vec()))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SmsEncodingMode {
    BinaryPduDcs04,
    Gsm7Base85Fallback,
}

#[derive(Clone)]
pub struct VirtualSmsModemEndpoint {
    inbox: Arc<Mutex<VecDeque<(String, SmsEncodingMode, String)>>>,
    notify: Arc<Notify>,
}

pub fn virtual_sms_pair() -> (VirtualSmsModemEndpoint, VirtualSmsModemEndpoint) {
    (
        VirtualSmsModemEndpoint {
            inbox: Arc::new(Mutex::new(VecDeque::new())),
            notify: Arc::new(Notify::new()),
        },
        VirtualSmsModemEndpoint {
            inbox: Arc::new(Mutex::new(VecDeque::new())),
            notify: Arc::new(Notify::new()),
        },
    )
}

/// Cellular AT SMS (`DCS=0x04` binary + `GSM-7 Base85` fallback) adapter with minor-currency tariff governor.
pub struct CellularSmsAdapter {
    adapter_id: String,
    mode: SmsEncodingMode,
    caps: TransportCapabilities,
    governor: Arc<PersistedTransportGovernor>,
    policy: GovernorPolicy,
    cost_per_sms_minor: u64,
    local_rx: VirtualSmsModemEndpoint,
    remote_tx: VirtualSmsModemEndpoint,
}

impl CellularSmsAdapter {
    pub fn new_virtual(
        adapter_id: impl Into<String>,
        mode: SmsEncodingMode,
        cost_per_sms_minor: u64,
        governor: Arc<PersistedTransportGovernor>,
        policy: GovernorPolicy,
        local_rx: VirtualSmsModemEndpoint,
        remote_tx: VirtualSmsModemEndpoint,
    ) -> Self {
        let mtu = match mode {
            SmsEncodingMode::BinaryPduDcs04 => SMS_BINARY_MAX_BYTES,
            SmsEncodingMode::Gsm7Base85Fallback => 128, // 128B -> 160 septets
        };
        Self {
            adapter_id: adapter_id.into(),
            mode,
            caps: TransportCapabilities {
                transport_class: "sms".to_string(),
                realization_mode: AdapterRealizationMode::Simulated,
                mtu_bytes: mtu,
                supports_bidirectional: true,
                supports_l2cap_coc: false,
                latency_class: LatencyClass::Seconds,
                tariff_minor_units_per_msg: cost_per_sms_minor,
                regulatory_profile: RegulatoryProfile::CellularCertified,
                encryption_allowed: true,
                rx_only: false,
            },
            governor,
            policy,
            cost_per_sms_minor,
            local_rx,
            remote_tx,
        }
    }
}

impl TransportAdapter for CellularSmsAdapter {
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
            peer.validate_pinning_for_schemes(&["sms"])?;
            let e164 = peer
                .uri
                .strip_prefix("sms://")
                .and_then(|rest| rest.split('/').next())
                .ok_or_else(|| {
                    TransportError::InvalidEndpoint("expected sms://<e164>/<pubkey>".to_string())
                })?;
            let wire_payload = match self.mode {
                SmsEncodingMode::BinaryPduDcs04 => {
                    let (_tpdu_len, pdu_hex) = encode_sms_submit_binary_pdu(e164, frame)?;
                    pdu_hex
                }
                SmsEncodingMode::Gsm7Base85Fallback => {
                    let mut buf = [0u8; 256];
                    let n = gsm7_base85_encode(frame, &mut buf)?;
                    let septets = gsm7_septet_count(&buf[..n])?;
                    if septets > SMS_GSM7_MAX_SEPTETS {
                        return Err(TransportError::MtuExceeded {
                            len: septets,
                            mtu: SMS_GSM7_MAX_SEPTETS,
                        });
                    }
                    String::from_utf8(buf[..n].to_vec())
                        .map_err(|e| TransportError::InvalidFrame(e.to_string()))?
                }
            };
            self.governor.admit_and_charge(
                &self.policy,
                0,
                7,
                125,
                23,
                peer.encrypted,
                0,
                self.cost_per_sms_minor,
                now_ms,
            )?;
            self.remote_tx.inbox.lock().await.push_back((
                peer.peer_id.clone(),
                self.mode,
                wire_payload,
            ));
            self.remote_tx.notify.notify_one();
            Ok(SendReceipt {
                adapter_id: self.adapter_id.clone(),
                realization_mode: self.caps.realization_mode,
                bytes_sent: frame.len(),
                airtime_ms: 0,
                cost_minor_units: self.cost_per_sms_minor,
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
                    if let Some((peer_id, mode, wire_str)) = item {
                        let payload = match mode {
                            SmsEncodingMode::BinaryPduDcs04 => {
                                let (_addr, bytes) = decode_sms_submit_binary_pdu(&wire_str)?;
                                bytes
                            }
                            SmsEncodingMode::Gsm7Base85Fallback => {
                                let mut out = vec![0u8; wire_str.len()];
                                let n = gsm7_base85_decode(wire_str.as_bytes(), &mut out)?;
                                out.truncate(n);
                                out
                            }
                        };
                        return Ok(Some(ReceivedFrame {
                            peer_id,
                            payload,
                            telemetry: LinkTelemetry {
                                rssi_dbm: Some(-95),
                                snr_db: None,
                                lqi: None,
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

/// NB-IoT / LTE-M 0-RTT Noise-over-UDP adapter using real `tokio::net::UdpSocket`.
pub struct NbIotUdpAdapter {
    adapter_id: String,
    socket: UdpSocket,
    remote_addr: SocketAddr,
    caps: TransportCapabilities,
    governor: Arc<PersistedTransportGovernor>,
    policy: GovernorPolicy,
}

impl NbIotUdpAdapter {
    pub async fn bind(
        adapter_id: impl Into<String>,
        bind_addr: SocketAddr,
        remote_addr: SocketAddr,
        governor: Arc<PersistedTransportGovernor>,
        policy: GovernorPolicy,
    ) -> Result<Self, TransportError> {
        let socket = UdpSocket::bind(bind_addr).await?;
        let realization_mode = if bind_addr.ip().is_loopback() && remote_addr.ip().is_loopback() {
            AdapterRealizationMode::Loopback
        } else {
            AdapterRealizationMode::Physical
        };
        Ok(Self {
            adapter_id: adapter_id.into(),
            socket,
            remote_addr,
            caps: TransportCapabilities {
                transport_class: "nbiot".to_string(),
                realization_mode,
                mtu_bytes: 1024,
                supports_bidirectional: true,
                supports_l2cap_coc: false,
                latency_class: LatencyClass::SubSecond,
                tariff_minor_units_per_msg: 1,
                regulatory_profile: RegulatoryProfile::CellularCertified,
                encryption_allowed: true,
                rx_only: false,
            },
            governor,
            policy,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        Ok(self.socket.local_addr()?)
    }
}

impl TransportAdapter for NbIotUdpAdapter {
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
            peer.validate_pinning_for_schemes(&["coap+nbiot", "nbiot", "dtn"])?;
            if frame.len() > self.caps.mtu_bytes {
                return Err(TransportError::MtuExceeded {
                    len: frame.len(),
                    mtu: self.caps.mtu_bytes,
                });
            }
            self.governor.admit_and_charge(
                &self.policy,
                0,
                7,
                125,
                23,
                peer.encrypted,
                0,
                self.caps.tariff_minor_units_per_msg,
                now_ms,
            )?;
            let sent = self.socket.send_to(frame, self.remote_addr).await?;
            Ok(SendReceipt {
                adapter_id: self.adapter_id.clone(),
                realization_mode: self.caps.realization_mode,
                bytes_sent: sent,
                airtime_ms: 0,
                cost_minor_units: self.caps.tariff_minor_units_per_msg,
                fragments_sent: 1,
            })
        })
    }

    fn recv_frame(&self, timeout_ms: u64) -> TransportFuture<'_, Option<ReceivedFrame>> {
        Box::pin(async move {
            let mut buf = vec![0u8; 2048];
            let dur = tokio::time::Duration::from_millis(timeout_ms.max(1));
            let res = tokio::time::timeout(dur, self.socket.recv_from(&mut buf)).await;
            let Ok(Ok((n, src))) = res else {
                return Ok(None);
            };
            buf.truncate(n);
            Ok(Some(ReceivedFrame {
                peer_id: src.to_string(),
                payload: buf,
                telemetry: LinkTelemetry {
                    rssi_dbm: Some(-98),
                    snr_db: Some(4.0),
                    lqi: None,
                    freq_hz: None,
                    timestamp_ms: 1,
                },
            }))
        })
    }
}
