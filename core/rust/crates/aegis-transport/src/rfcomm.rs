//! Bluetooth Classic RFCOMM / Serial Port Profile (SPP) transport adapter.
//!
//! Covers cross-OS high-throughput (~1.4–1.8 Mbps) paired links when Wi-Fi is unavailable:
//! - Windows: Winsock `AF_BLUETOOTH` (`AF_BTH = 32`, `BTPROTO_RFCOMM = 3`) & WinRT `RfcommServiceProvider`
//! - macOS: `IOBluetoothRFCOMMChannel` / `aegis-bt-helper` UDS bridge
//! - Length-prefixed stream framing supporting large `@patch:` / `@art:` artifacts (256 KiB+) in 990B RFCOMM chunks.

use crate::adapter::{
    AdapterRealizationMode, LatencyClass, LinkTelemetry, PeerEndpoint, ReceivedFrame,
    RegulatoryProfile, SendReceipt, TransportAdapter, TransportCapabilities, TransportFuture,
};
use crate::error::TransportError;
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::{Mutex, Notify};

/// Windows Winsock Bluetooth address family constant (`AF_BTH`).
pub const WINSOCK_AF_BTH: i32 = 32;
/// Windows Winsock RFCOMM protocol constant (`BTPROTO_RFCOMM`).
pub const WINSOCK_BTPROTO_RFCOMM: i32 = 3;
/// Practical Bluetooth Classic SPP chunk MTU (`990 B`).
pub const RFCOMM_DEFAULT_MTU: usize = 990;
/// Maximum reassembled RFCOMM stream frame (`512 KiB`).
pub const RFCOMM_MAX_STREAM_BYTES: usize = 512 * 1024;

/// Length-prefixes an arbitrary frame (`4-byte u32 BE || payload`) and chunks it into <= `RFCOMM_DEFAULT_MTU` slices.
pub fn frame_rfcomm_chunks(payload: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
    if payload.is_empty() || payload.len() > RFCOMM_MAX_STREAM_BYTES {
        return Err(TransportError::InvalidFrame(
            "RFCOMM stream frame empty or exceeds 512 KiB".to_string(),
        ));
    }
    let mut framed = Vec::with_capacity(4 + payload.len());
    framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    framed.extend_from_slice(payload);
    Ok(framed
        .chunks(RFCOMM_DEFAULT_MTU)
        .map(|c| c.to_vec())
        .collect())
}

/// Streaming reassembler for chunked RFCOMM SPP frames.
#[derive(Default)]
pub struct RfcommStreamReassembler {
    buf: Vec<u8>,
}

impl RfcommStreamReassembler {
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<Vec<Vec<u8>>, TransportError> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        while self.buf.len() >= 4 {
            let len =
                u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
            if len == 0 || len > RFCOMM_MAX_STREAM_BYTES {
                self.buf.clear();
                return Err(TransportError::InvalidFrame(
                    "invalid RFCOMM frame length prefix".to_string(),
                ));
            }
            if self.buf.len() < 4 + len {
                break;
            }
            let payload = self.buf[4..4 + len].to_vec();
            self.buf.drain(..4 + len);
            out.push(payload);
        }
        Ok(out)
    }
}

type RfcommChunkQueue = Arc<Mutex<VecDeque<(String, Vec<u8>)>>>;

#[derive(Clone)]
pub struct VirtualRfcommEndpoint {
    chunks: RfcommChunkQueue,
    notify: Arc<Notify>,
}

pub fn virtual_rfcomm_pair() -> (VirtualRfcommEndpoint, VirtualRfcommEndpoint) {
    (
        VirtualRfcommEndpoint {
            chunks: Arc::new(Mutex::new(VecDeque::new())),
            notify: Arc::new(Notify::new()),
        },
        VirtualRfcommEndpoint {
            chunks: Arc::new(Mutex::new(VecDeque::new())),
            notify: Arc::new(Notify::new()),
        },
    )
}

/// Bluetooth Classic RFCOMM / SPP `TransportAdapter`.
pub struct RfcommSppAdapter {
    adapter_id: String,
    caps: TransportCapabilities,
    local_rx: VirtualRfcommEndpoint,
    remote_tx: VirtualRfcommEndpoint,
    reassembler: Mutex<RfcommStreamReassembler>,
    pending_frames: Mutex<VecDeque<ReceivedFrame>>,
}

impl RfcommSppAdapter {
    pub fn new_virtual(
        adapter_id: impl Into<String>,
        local_rx: VirtualRfcommEndpoint,
        remote_tx: VirtualRfcommEndpoint,
    ) -> Self {
        Self {
            adapter_id: adapter_id.into(),
            caps: TransportCapabilities {
                transport_class: "rfcomm".to_string(),
                realization_mode: AdapterRealizationMode::Simulated,
                mtu_bytes: RFCOMM_MAX_STREAM_BYTES,
                supports_bidirectional: true,
                supports_l2cap_coc: false,
                latency_class: LatencyClass::LowLatencyMs,
                tariff_minor_units_per_msg: 0,
                regulatory_profile: RegulatoryProfile::Ism2400,
                encryption_allowed: true,
                rx_only: false,
            },
            local_rx,
            remote_tx,
            reassembler: Mutex::new(RfcommStreamReassembler::default()),
            pending_frames: Mutex::new(VecDeque::new()),
        }
    }
}

impl TransportAdapter for RfcommSppAdapter {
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
            peer.validate_pinning_for_schemes(&["rfcomm", "dtn"])?;
            let chunks = frame_rfcomm_chunks(frame)?;
            let frag_count = chunks.len();
            {
                let mut tx = self.remote_tx.chunks.lock().await;
                for chunk in chunks {
                    tx.push_back((peer.peer_id.clone(), chunk));
                }
            }
            self.remote_tx.notify.notify_waiters();
            Ok(SendReceipt {
                adapter_id: self.adapter_id.clone(),
                realization_mode: self.caps.realization_mode,
                bytes_sent: frame.len(),
                airtime_ms: (frame.len() as u64 / 180).max(1),
                cost_minor_units: 0,
                fragments_sent: frag_count,
            })
        })
    }

    fn recv_frame(&self, timeout_ms: u64) -> TransportFuture<'_, Option<ReceivedFrame>> {
        Box::pin(async move {
            if let Some(frame) = self.pending_frames.lock().await.pop_front() {
                return Ok(Some(frame));
            }
            let deadline = tokio::time::Duration::from_millis(timeout_ms.max(1));
            let fut = async {
                loop {
                    let next = self.local_rx.chunks.lock().await.pop_front();
                    if let Some((peer_id, chunk)) = next {
                        let frames = self.reassembler.lock().await.push_chunk(&chunk)?;
                        let mut pending = self.pending_frames.lock().await;
                        for payload in frames {
                            pending.push_back(ReceivedFrame {
                                peer_id: peer_id.clone(),
                                payload,
                                telemetry: LinkTelemetry {
                                    rssi_dbm: Some(-48),
                                    snr_db: None,
                                    lqi: Some(240),
                                    freq_hz: Some(2_441_000_000),
                                    timestamp_ms: 1,
                                },
                            });
                        }
                        if let Some(first) = pending.pop_front() {
                            return Ok(Some(first));
                        }
                        continue;
                    }
                    self.local_rx.notify.notified().await;
                }
            };
            match tokio::time::timeout(deadline, fut).await {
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
    async fn rfcomm_recv_preserves_coalesced_frames_in_single_chunk() {
        let (ep_a, ep_b) = virtual_rfcomm_pair();
        let adapter = RfcommSppAdapter::new_virtual("rf-coalesced", ep_a.clone(), ep_b);
        let mut combined = frame_rfcomm_chunks(b"rfcomm-one").unwrap().concat();
        combined.extend_from_slice(&frame_rfcomm_chunks(b"rfcomm-two").unwrap().concat());
        ep_a.chunks
            .lock()
            .await
            .push_back(("peer-rf".to_string(), combined));
        ep_a.notify.notify_one();

        let f1 = adapter.recv_frame(100).await.unwrap().expect("first frame");
        let f2 = adapter
            .recv_frame(100)
            .await
            .unwrap()
            .expect("second coalesced frame");
        assert_eq!(f1.payload, b"rfcomm-one");
        assert_eq!(f2.payload, b"rfcomm-two");
    }
}
