//! BLE 4.2/5.x GATT & L2CAP Connection-Oriented Channel (CoC) transport adapters.
//!
//! Enforces real hardware constraints discovered on Windows Win11 (`MaxAdvertisementDataLength = 31`,
//! zero WinRT L2CAP CoC types) and macOS (`CBCentralManager`/`CBPeripheralManager`/L2CAP CoC behind
//! Aqua GUI `aegis-bt-helper` UDS JSON-line bridge).

use crate::adapter::{
    AdapterRealizationMode, LatencyClass, LinkTelemetry, PeerEndpoint, ReceivedFrame,
    RegulatoryProfile, SendReceipt, TransportAdapter, TransportCapabilities, TransportFuture,
};
use crate::error::TransportError;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};
#[cfg(unix)]
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, Notify};

/// 128-bit AEGIS GATT Service UUID matching `macos/aegis-bt-helper`.
pub const AEGIS_BLE_SERVICE_UUID: &str = "ae150001-6a5e-4f3b-9e2c-0001ae150001";
pub const AEGIS_BLE_RX_CHAR_UUID: &str = "ae150002-6a5e-4f3b-9e2c-0001ae150001";
pub const AEGIS_BLE_TX_CHAR_UUID: &str = "ae150003-6a5e-4f3b-9e2c-0001ae150001";

/// Legacy BT 4.2 advertising PDU ceiling (`31 B`).
pub const BLE_LEGACY_ADV_MAX_BYTES: usize = 31;
/// Default unnegotiated ATT payload (`MTU 23 - 3`).
pub const BLE_GATT_MIN_PAYLOAD: usize = 20;
/// Safe cross-OS BLE 4.2+ negotiated ATT payload (`MTU 247 - 3 = 244 B`).
pub const BLE_GATT_SAFE_PAYLOAD_247: usize = 244;
/// Extended BLE 5.x ATT characteristic ceiling (`MTU 512 - 3 = 509 B`).
pub const BLE_GATT_MAX_PAYLOAD_512: usize = 509;
/// L2CAP Credit-Based CoC max SDU (`65,535 B`).
pub const BLE_L2CAP_MAX_SDU: usize = 65_535;

/// Platform capability profile for BLE peer-to-peer links.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlePlatformProfile {
    pub supports_peripheral_gatt: bool,
    pub supports_central_gatt: bool,
    pub supports_extended_advertising: bool,
    pub supports_l2cap_coc: bool,
    pub max_adv_bytes: usize,
    pub default_att_payload_bytes: usize,
}

impl BlePlatformProfile {
    /// Local Windows Intel AC 8265 (BT 4.2): GATT Server + Client supported, L2CAP CoC unsupported in WinRT.
    pub const fn windows_bt42() -> Self {
        Self {
            supports_peripheral_gatt: true,
            supports_central_gatt: true,
            supports_extended_advertising: false,
            supports_l2cap_coc: false,
            max_adv_bytes: BLE_LEGACY_ADV_MAX_BYTES,
            default_att_payload_bytes: BLE_GATT_SAFE_PAYLOAD_247,
        }
    }

    /// macOS CoreBluetooth via signed `aegis-bt-helper.app`: GATT + L2CAP CoC supported, extended scan unavailable.
    pub const fn macos_aqua_helper() -> Self {
        Self {
            supports_peripheral_gatt: true,
            supports_central_gatt: true,
            supports_extended_advertising: false,
            supports_l2cap_coc: true,
            max_adv_bytes: BLE_LEGACY_ADV_MAX_BYTES,
            default_att_payload_bytes: BLE_GATT_SAFE_PAYLOAD_247,
        }
    }

    /// Linux BlueZ: full GATT + L2CAP CoC + Coded PHY/ExtAdv when hardware supports it.
    pub const fn linux_bluez() -> Self {
        Self {
            supports_peripheral_gatt: true,
            supports_central_gatt: true,
            supports_extended_advertising: true,
            supports_l2cap_coc: true,
            max_adv_bytes: BLE_LEGACY_ADV_MAX_BYTES,
            default_att_payload_bytes: BLE_GATT_MAX_PAYLOAD_512,
        }
    }
}

/// Validates that an advertising PDU fits the universal BT 4.2 31-byte legacy advertising limit
/// (2B Flags AD + 18B 128-bit Service UUID AD = 20B, leaving up to 11B for short local name).
pub fn build_legacy_adv_pdu(short_name: &str) -> Result<Vec<u8>, TransportError> {
    let name_bytes = short_name.as_bytes();
    // Flags: [2, 0x01, 0x06] (3B) + 128-bit UUID complete: [17, 0x07, <16B UUID>] (18B) = 21B
    let base_len = 21usize;
    let name_ad_len = if name_bytes.is_empty() {
        0
    } else {
        2 + name_bytes.len()
    };
    if base_len + name_ad_len > BLE_LEGACY_ADV_MAX_BYTES {
        return Err(TransportError::MtuExceeded {
            len: base_len + name_ad_len,
            mtu: BLE_LEGACY_ADV_MAX_BYTES,
        });
    }
    let mut pdu = Vec::with_capacity(base_len + name_ad_len);
    pdu.extend_from_slice(&[2, 0x01, 0x06, 17, 0x07]);
    // Standard 128-bit service UUID in little-endian advertising wire order
    pdu.extend_from_slice(&[
        0x01, 0x00, 0x15, 0xAE, 0x01, 0x00, 0x2C, 0x9E, 0x3B, 0x4F, 0x5E, 0x6A, 0x01, 0x00, 0x15,
        0xAE,
    ]);
    if !name_bytes.is_empty() {
        pdu.push((1 + name_bytes.len()) as u8);
        pdu.push(0x08); // Shortened Local Name AD type
        pdu.extend_from_slice(name_bytes);
    }
    Ok(pdu)
}

/// JSON-line request matching `macos/aegis-bt-helper/Sources/AegisBtHelper/Protocol.swift`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MacHelperRequest {
    pub id: String,
    pub op: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub psm: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_name: Option<String>,
}

/// JSON-line event/response from `aegis-bt-helper`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MacHelperResponse {
    pub id: Option<String>,
    pub event: String,
    pub ok: bool,
    pub authorization: Option<String>,
    pub central_state: Option<String>,
    pub peripheral_state: Option<String>,
    pub psm: Option<u16>,
    pub peer_id: Option<String>,
    pub payload_b64: Option<String>,
    pub rssi: Option<i16>,
    pub mtu_bytes: Option<usize>,
    pub error: Option<String>,
}

/// Maximum JSON-line response bytes accepted from the macOS BT UDS helper (`256 KiB`).
pub const MAX_MAC_HELPER_LINE_BYTES: usize = 256 * 1024;

/// Reads a single newline-delimited response bounded by both `timeout` and `max_bytes`.
pub async fn read_bounded_line_with_timeout<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: tokio::time::Duration,
) -> Result<String, TransportError> {
    let mut resp_line = String::new();
    let n = tokio::time::timeout(timeout, async {
        reader
            .take((max_bytes as u64).saturating_add(1))
            .read_line(&mut resp_line)
            .await
    })
    .await
    .map_err(|_| TransportError::Timeout)??;
    if n == 0 {
        return Err(TransportError::Unavailable(
            "macOS BT helper EOF".to_string(),
        ));
    }
    if resp_line.len() > max_bytes || !resp_line.ends_with('\n') {
        return Err(TransportError::InvalidFrame(
            "macOS BT helper response exceeded max line size or lacked newline".to_string(),
        ));
    }
    Ok(resp_line)
}

#[cfg(unix)]
/// Async Unix domain socket client talking to `aegis-bt-helper.app` in Aqua GUI session.
pub struct MacBtUdsBridge {
    stream: Mutex<BufReader<tokio::net::UnixStream>>,
}

#[cfg(unix)]
impl MacBtUdsBridge {
    pub async fn connect(socket_path: impl AsRef<std::path::Path>) -> Result<Self, TransportError> {
        let stream = tokio::net::UnixStream::connect(socket_path).await?;
        Ok(Self {
            stream: Mutex::new(BufReader::new(stream)),
        })
    }

    pub async fn send_request(
        &self,
        req: &MacHelperRequest,
    ) -> Result<MacHelperResponse, TransportError> {
        let mut line =
            serde_json::to_string(req).map_err(|e| TransportError::InvalidFrame(e.to_string()))?;
        line.push('\n');
        let timeout = tokio::time::Duration::from_secs(10);
        let mut guard = self.stream.lock().await;
        tokio::time::timeout(timeout, guard.get_mut().write_all(line.as_bytes()))
            .await
            .map_err(|_| TransportError::Timeout)??;
        let resp_line =
            read_bounded_line_with_timeout(&mut *guard, MAX_MAC_HELPER_LINE_BYTES, timeout).await?;
        serde_json::from_str(&resp_line).map_err(|e| TransportError::InvalidFrame(e.to_string()))
    }
}

/// In-memory virtual BLE airlink pair (GATT 244B/509B or L2CAP CoC) for deterministic Stage 0 tests.
#[derive(Clone)]
pub struct VirtualBleEndpoint {
    inbox: Arc<Mutex<VecDeque<ReceivedFrame>>>,
    notify: Arc<Notify>,
}

pub fn virtual_ble_pair() -> (VirtualBleEndpoint, VirtualBleEndpoint) {
    let a = VirtualBleEndpoint {
        inbox: Arc::new(Mutex::new(VecDeque::new())),
        notify: Arc::new(Notify::new()),
    };
    let b = VirtualBleEndpoint {
        inbox: Arc::new(Mutex::new(VecDeque::new())),
        notify: Arc::new(Notify::new()),
    };
    (a, b)
}

/// Async BLE GATT (or opportunistic L2CAP CoC) `TransportAdapter`.
pub struct BleAdapter {
    adapter_id: String,
    caps: TransportCapabilities,
    profile: BlePlatformProfile,
    local_rx: VirtualBleEndpoint,
    remote_tx: VirtualBleEndpoint,
    use_l2cap: bool,
}

impl BleAdapter {
    pub fn new_virtual(
        adapter_id: impl Into<String>,
        profile: BlePlatformProfile,
        use_l2cap: bool,
        local_rx: VirtualBleEndpoint,
        remote_tx: VirtualBleEndpoint,
    ) -> Self {
        let mtu = if use_l2cap {
            BLE_L2CAP_MAX_SDU
        } else {
            profile.default_att_payload_bytes
        };
        let transport_class = if use_l2cap { "ble_l2cap" } else { "ble_gatt" };
        Self {
            adapter_id: adapter_id.into(),
            caps: TransportCapabilities {
                transport_class: transport_class.to_string(),
                realization_mode: AdapterRealizationMode::Simulated,
                mtu_bytes: mtu,
                supports_bidirectional: true,
                supports_l2cap_coc: profile.supports_l2cap_coc,
                latency_class: LatencyClass::LowLatencyMs,
                tariff_minor_units_per_msg: 0,
                regulatory_profile: RegulatoryProfile::Ism2400,
                encryption_allowed: true,
                rx_only: false,
            },
            profile,
            local_rx,
            remote_tx,
            use_l2cap,
        }
    }
}

impl TransportAdapter for BleAdapter {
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
            peer.validate_pinning_for_schemes(&["ble", "dtn"])?;
            if self.use_l2cap && !self.profile.supports_l2cap_coc {
                return Err(TransportError::UnsupportedOnPlatform(
                    "BLE L2CAP CoC unavailable on this host OS (Windows WinRT lacks L2CAP CoC)",
                ));
            }
            if frame.len() > self.caps.mtu_bytes {
                return Err(TransportError::MtuExceeded {
                    len: frame.len(),
                    mtu: self.caps.mtu_bytes,
                });
            }
            let pkt = ReceivedFrame {
                peer_id: peer.peer_id.clone(),
                payload: frame.to_vec(),
                telemetry: LinkTelemetry {
                    rssi_dbm: Some(-52),
                    snr_db: None,
                    lqi: Some(230),
                    freq_hz: Some(2_402_000_000),
                    timestamp_ms: 1,
                },
            };
            self.remote_tx.inbox.lock().await.push_back(pkt);
            self.remote_tx.notify.notify_one();
            Ok(SendReceipt {
                adapter_id: self.adapter_id.clone(),
                realization_mode: self.caps.realization_mode,
                bytes_sent: frame.len(),
                airtime_ms: 3,
                cost_minor_units: 0,
                fragments_sent: 1,
            })
        })
    }

    fn recv_frame(&self, timeout_ms: u64) -> TransportFuture<'_, Option<ReceivedFrame>> {
        Box::pin(async move {
            let deadline = tokio::time::Duration::from_millis(timeout_ms.max(1));
            let fut = async {
                loop {
                    if let Some(item) = self.local_rx.inbox.lock().await.pop_front() {
                        return Some(item);
                    }
                    self.local_rx.notify.notified().await;
                }
            };
            match tokio::time::timeout(deadline, fut).await {
                Ok(item) => Ok(item),
                Err(_) => Ok(None),
            }
        })
    }
}
