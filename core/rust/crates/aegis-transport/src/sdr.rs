//! RX-first `SoapySDR` runtime-dlopen / out-of-process IPC adapter trait (ZERO GPL linkage!).
//!
//! Never links `librtlsdr`, GNU Radio, or any GPL library into AEGIS binaries.
//! Enforces strict RX-only default; TX requires explicit `LAB_COAX_ONLY` + `coax_interlock_confirmed`
//! + `attenuated-tx` endpoint + `<= 15 dBm` bench ceiling via `PersistedTransportGovernor`.

use crate::adapter::{
    AdapterRealizationMode, LatencyClass, LinkTelemetry, PeerEndpoint, ReceivedFrame,
    RegulatoryProfile, SendReceipt, TransportAdapter, TransportCapabilities, TransportFuture,
};
use crate::error::TransportError;
use crate::governor::{GovernorPolicy, PersistedTransportGovernor};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::{Mutex, Notify};

/// Out-of-process SoapySDR worker IPC command/event envelope (avoids in-process GPL linkage).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SoapyIpcCommand {
    pub driver: String,
    pub mode: String, // "rx-only" or "attenuated-tx"
    pub center_freq_hz: u64,
    pub sample_rate_hz: u32,
    pub tx_gain_db: Option<i32>,
    pub payload_b64: Option<String>,
}

/// Runtime-dlopen / out-of-process IPC backend trait for SDR hardware.
pub trait SoapySdrBackend: Send + Sync {
    fn driver_name(&self) -> &str;
    fn realization_mode(&self) -> AdapterRealizationMode;
    fn is_rx_only(&self) -> bool;
    fn submit_tx_burst(
        &self,
        freq_hz: u64,
        tx_power_dbm: i32,
        frame: &[u8],
    ) -> Result<(), TransportError>;
    fn poll_rx_demod(&self) -> Result<Option<(Vec<u8>, LinkTelemetry)>, TransportError>;
}

/// Deterministic Stage 0 `SIMULATED` coax-bench SDR loopback backend (zero RF hardware emission).
pub struct SimulatedCoaxSdrBackend {
    driver: String,
    rx_only: bool,
    rx_queue: Mutex<VecDeque<(Vec<u8>, LinkTelemetry)>>,
    notify: Notify,
}

impl SimulatedCoaxSdrBackend {
    pub fn new(driver: impl Into<String>, rx_only: bool) -> Arc<Self> {
        Arc::new(Self {
            driver: driver.into(),
            rx_only,
            rx_queue: Mutex::new(VecDeque::new()),
            notify: Notify::new(),
        })
    }

    pub fn inject_rx_frame(&self, frame: Vec<u8>, rssi_dbm: i16, snr_db: f32, freq_hz: u64) {
        if let Ok(mut q) = self.rx_queue.try_lock() {
            q.push_back((
                frame,
                LinkTelemetry {
                    rssi_dbm: Some(rssi_dbm),
                    snr_db: Some(snr_db),
                    lqi: None,
                    freq_hz: Some(freq_hz),
                    timestamp_ms: 1,
                },
            ));
            self.notify.notify_one();
        }
    }
}

impl SoapySdrBackend for SimulatedCoaxSdrBackend {
    fn driver_name(&self) -> &str {
        &self.driver
    }

    fn realization_mode(&self) -> AdapterRealizationMode {
        AdapterRealizationMode::Simulated
    }

    fn is_rx_only(&self) -> bool {
        self.rx_only
    }

    fn submit_tx_burst(
        &self,
        freq_hz: u64,
        _tx_power_dbm: i32,
        frame: &[u8],
    ) -> Result<(), TransportError> {
        if self.rx_only {
            return Err(TransportError::SdrTxInterlockDenied(
                "SDR backend configured RX-only",
            ));
        }
        self.inject_rx_frame(frame.to_vec(), -35, 24.0, freq_hz);
        Ok(())
    }

    fn poll_rx_demod(&self) -> Result<Option<(Vec<u8>, LinkTelemetry)>, TransportError> {
        let mut q = self
            .rx_queue
            .try_lock()
            .map_err(|_| TransportError::Unavailable("SDR RX queue busy".to_string()))?;
        Ok(q.pop_front())
    }
}

/// RX-first `SoapySDR` `TransportAdapter` enforcing `LAB_COAX_ONLY` TX interlock.
pub struct SoapySdrAdapter {
    adapter_id: String,
    backend: Arc<dyn SoapySdrBackend>,
    caps: TransportCapabilities,
    governor: Arc<PersistedTransportGovernor>,
    policy: GovernorPolicy,
}

impl SoapySdrAdapter {
    pub fn new(
        adapter_id: impl Into<String>,
        backend: Arc<dyn SoapySdrBackend>,
        governor: Arc<PersistedTransportGovernor>,
        policy: GovernorPolicy,
    ) -> Self {
        let rx_only = backend.is_rx_only()
            || policy.regulatory_profile != RegulatoryProfile::LabCoaxOnly
            || !policy.coax_interlock_confirmed;
        let realization_mode = backend.realization_mode();
        Self {
            adapter_id: adapter_id.into(),
            backend,
            caps: TransportCapabilities {
                transport_class: "sdr".to_string(),
                realization_mode,
                mtu_bytes: 255,
                supports_bidirectional: !rx_only,
                supports_l2cap_coc: false,
                latency_class: LatencyClass::LowLatencyMs,
                tariff_minor_units_per_msg: 0,
                regulatory_profile: policy.regulatory_profile,
                encryption_allowed: true,
                rx_only,
            },
            governor,
            policy,
        }
    }
}

impl TransportAdapter for SoapySdrAdapter {
    fn id(&self) -> &str {
        &self.adapter_id
    }

    fn capabilities(&self) -> &TransportCapabilities {
        &self.caps
    }

    fn airtime_budget_remaining_ms(&self, now_ms: u64) -> TransportFuture<'_, Option<u64>> {
        Box::pin(async move {
            self.governor
                .remaining_airtime_ms(&self.policy, 921_400, now_ms)
        })
    }

    fn send_frame<'a>(
        &'a self,
        peer: &'a PeerEndpoint,
        frame: &'a [u8],
        now_ms: u64,
    ) -> TransportFuture<'a, SendReceipt> {
        Box::pin(async move {
            peer.validate_pinning_for_schemes(&["sdr", "dtn"])?;
            if self.caps.rx_only || !peer.uri.contains("/attenuated-tx/") {
                return Err(TransportError::SdrTxInterlockDenied(
                    "SDR TX denied: RX-only default requires LAB_COAX_ONLY + coax_interlock_confirmed + /attenuated-tx/ URI",
                ));
            }
            if frame.len() > self.caps.mtu_bytes {
                return Err(TransportError::MtuExceeded {
                    len: frame.len(),
                    mtu: self.caps.mtu_bytes,
                });
            }
            let freq_khz = peer.freq_khz.unwrap_or(921_400);
            let tx_power = peer.tx_power_dbm.unwrap_or(0);
            // 50 kbps GMSK narrowband custom baseband: ~16 ms for 100B frame
            let airtime_ms = ((frame.len() as u64 * 8).div_ceil(50)).max(1);
            self.governor.admit_and_charge(
                &self.policy,
                freq_khz,
                7,
                50,
                tx_power,
                peer.encrypted,
                airtime_ms,
                0,
                now_ms,
            )?;
            self.backend
                .submit_tx_burst(u64::from(freq_khz) * 1000, tx_power, frame)?;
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

    fn recv_frame(&self, _timeout_ms: u64) -> TransportFuture<'_, Option<ReceivedFrame>> {
        Box::pin(async move {
            let Some((payload, telemetry)) = self.backend.poll_rx_demod()? else {
                return Ok(None);
            };
            Ok(Some(ReceivedFrame {
                peer_id: self.backend.driver_name().to_string(),
                payload,
                telemetry,
            }))
        })
    }
}
