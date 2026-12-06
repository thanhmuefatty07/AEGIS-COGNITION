//! Multi-transport convergence `TransportRouter` integrating live adapters + BPv7 DTN store-and-forward.

use crate::adapter::{PeerEndpoint, SendReceipt, TransportAdapter};
use crate::dtn_bpv7::{Bpv7Bundle, ClusterPartitionState, DtnBundleStore, IpnEid, SideEffectClass};
use crate::error::TransportError;
use std::sync::Arc;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RouteOutcome {
    DeliveredDirect(SendReceipt),
    QueuedDtnBundle { bundle_id: String },
}

/// Converges live RF/wired/BLE/cellular adapters with SQLite-backed BPv7 DTN fallback
/// and partition fail-closed safety.
pub struct TransportRouter {
    adapters: Vec<Arc<dyn TransportAdapter>>,
    dtn_store: Arc<DtnBundleStore>,
    local_eid: IpnEid,
    next_seq: std::sync::atomic::AtomicU64,
}

impl TransportRouter {
    pub fn new(local_eid: IpnEid, dtn_store: Arc<DtnBundleStore>) -> Self {
        Self {
            adapters: Vec::new(),
            dtn_store,
            local_eid,
            next_seq: std::sync::atomic::AtomicU64::new(1),
        }
    }

    pub fn register_adapter(&mut self, adapter: Arc<dyn TransportAdapter>) {
        self.adapters.push(adapter);
    }

    /// Routes `payload` through the lowest-latency/lowest-cost eligible adapter, or falls back
    /// to the persistent BPv7 DTN queue if no direct adapter succeeds—failing closed whenever
    /// `partition_state == WriterPartitioned` and `side_effect.pauses_on_partition()`.
    #[allow(clippy::too_many_arguments)]
    pub async fn dispatch(
        &self,
        peer: &PeerEndpoint,
        dest_eid: IpnEid,
        payload: &[u8],
        side_effect: SideEffectClass,
        partition_state: ClusterPartitionState,
        bundle_lifetime_ms: u64,
        now_ms: u64,
    ) -> Result<RouteOutcome, TransportError> {
        peer.validate_pinning()?;
        if peer.uri.starts_with("http://") || peer.uri.starts_with("https://") {
            return Err(TransportError::InvalidEndpoint(
                "http/https schemes are not permitted on transport router".to_string(),
            ));
        }
        if partition_state == ClusterPartitionState::WriterPartitioned
            && side_effect.pauses_on_partition()
        {
            return Err(TransportError::PartitionPausesSideEffects);
        }

        // Order candidates by latency class, then tariff cost, skipping RX-only or undersized MTU adapters.
        let mut candidates: Vec<&Arc<dyn TransportAdapter>> = self
            .adapters
            .iter()
            .filter(|a| {
                let c = a.capabilities();
                !c.rx_only
                    && payload.len() <= c.mtu_bytes
                    && (!peer.encrypted || c.encryption_allowed)
            })
            .collect();
        candidates.sort_by_key(|a| {
            let c = a.capabilities();
            (c.latency_class, c.tariff_minor_units_per_msg)
        });

        for adapter in candidates {
            if let Ok(receipt) = adapter.send_frame(peer, payload, now_ms).await {
                return Ok(RouteOutcome::DeliveredDirect(receipt));
            }
        }

        let seq = self
            .next_seq
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let bundle = Bpv7Bundle {
            bundle_flags: 0,
            destination: dest_eid,
            source: self.local_eid,
            report_to: self.local_eid,
            creation_ms: now_ms,
            sequence_num: seq,
            lifetime_ms: bundle_lifetime_ms,
            payload: payload.to_vec(),
        };
        let bundle_id = bundle.bundle_id();
        self.dtn_store
            .enqueue(&bundle, side_effect, partition_state, now_ms)?;
        Ok(RouteOutcome::QueuedDtnBundle { bundle_id })
    }

    /// Drains queued DTN bundles once an adapter becomes reachable.
    pub async fn flush_dtn_queue(
        &self,
        peer: &PeerEndpoint,
        adapter_idx: usize,
        now_ms: u64,
    ) -> Result<usize, TransportError> {
        peer.validate_pinning()?;
        if peer.uri.starts_with("http://") || peer.uri.starts_with("https://") {
            return Err(TransportError::InvalidEndpoint(
                "http/https schemes are not permitted on transport router".to_string(),
            ));
        }
        let adapter = self
            .adapters
            .get(adapter_idx)
            .ok_or_else(|| TransportError::Unavailable("missing adapter index".to_string()))?;
        let caps = adapter.capabilities();
        if caps.rx_only {
            return Err(TransportError::InvalidEndpoint(
                "cannot flush DTN queue over rx-only adapter".to_string(),
            ));
        }
        if peer.encrypted && !caps.encryption_allowed {
            return Err(TransportError::RegulatoryBlocked(
                "adapter regulatory profile forbids encrypted frames".to_string(),
            ));
        }
        let mut sent = 0usize;
        while let Some((bundle, side_effect)) = self.dtn_store.pop_next_with_class(now_ms)? {
            let cbor = match bundle.encode_cbor() {
                Ok(bytes) => bytes,
                Err(err) => {
                    self.dtn_store.enqueue(
                        &bundle,
                        side_effect,
                        ClusterPartitionState::WriterReachable,
                        now_ms,
                    )?;
                    return Err(err);
                }
            };
            if let Err(err) = adapter.send_frame(peer, &cbor, now_ms).await {
                // Re-enqueue preserving the bundle's original side_effect_class
                self.dtn_store.enqueue(
                    &bundle,
                    side_effect,
                    ClusterPartitionState::WriterReachable,
                    now_ms,
                )?;
                return Err(err);
            }
            sent += 1;
        }
        Ok(sent)
    }
}
