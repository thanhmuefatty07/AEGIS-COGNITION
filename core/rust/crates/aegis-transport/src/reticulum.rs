//! Reticulum-compatible self-certifying multi-hop mesh addressing & routing (`rns://`).
//!
//! - Destination Hash (`16 B`): `SHA-256(x25519_pub || ed25519_pub)[..16]` (zero DNS/IP required).
//! - Header Type 1 (`19 B` overhead): `flags(1) + hops(1) + dest_hash(16) + context(1) + payload`.
//! - Header Type 2 (`35 B` overhead): `flags(1) + hops(1) + transport_id(16) + dest_hash(16) + context(1) + payload`.
//! - Ed25519 signed `ReticulumAnnounce` verification + loop-free hop forwarding (`seen_hashes` bounded ring).

use crate::error::TransportError;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};

pub const RNS_DEST_HASH_LEN: usize = 16;
pub const RNS_HEADER_TYPE_1_OVERHEAD: usize = 19;
pub const RNS_HEADER_TYPE_2_OVERHEAD: usize = 35;
pub const RNS_MAX_HOPS: u8 = 128;
pub const RNS_MAX_ROUTES: usize = 1024;

/// Computes the 16-byte self-certifying Reticulum destination hash from X25519 + Ed25519 public keys.
pub fn reticulum_destination_hash(
    enc_pub: &[u8; 32],
    sig_pub: &[u8; 32],
) -> [u8; RNS_DEST_HASH_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(enc_pub);
    hasher.update(sig_pub);
    let digest = hasher.finalize();
    let mut out = [0u8; RNS_DEST_HASH_LEN];
    out.copy_from_slice(&digest[..RNS_DEST_HASH_LEN]);
    out
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReticulumHeaderType {
    Type1 = 0,
    Type2 = 1,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReticulumPacketType {
    Data = 0,
    Announce = 1,
    LinkRequest = 2,
    Proof = 3,
}

/// Reticulum-compatible multi-hop wire packet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReticulumPacket {
    pub header_type: ReticulumHeaderType,
    pub packet_type: ReticulumPacketType,
    pub hops: u8,
    pub transport_id: Option<[u8; RNS_DEST_HASH_LEN]>,
    pub destination_hash: [u8; RNS_DEST_HASH_LEN],
    pub context: u8,
    pub payload: Vec<u8>,
}

impl ReticulumPacket {
    pub fn packet_hash(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update([((self.header_type as u8) << 6) | (self.packet_type as u8)]);
        hasher.update(self.destination_hash);
        hasher.update([self.context]);
        hasher.update(&self.payload);
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    pub fn encode(&self) -> Result<Vec<u8>, TransportError> {
        let flags = ((self.header_type as u8) << 6) | (self.packet_type as u8);
        let mut out = Vec::with_capacity(RNS_HEADER_TYPE_2_OVERHEAD + self.payload.len());
        out.push(flags);
        out.push(self.hops);
        match self.header_type {
            ReticulumHeaderType::Type1 => {}
            ReticulumHeaderType::Type2 => {
                let tid = self.transport_id.ok_or_else(|| {
                    TransportError::InvalidFrame("HeaderType2 requires transport_id".to_string())
                })?;
                out.extend_from_slice(&tid);
            }
        }
        out.extend_from_slice(&self.destination_hash);
        out.push(self.context);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, TransportError> {
        if raw.len() < RNS_HEADER_TYPE_1_OVERHEAD {
            return Err(TransportError::InvalidFrame(
                "Reticulum packet shorter than 19 B".to_string(),
            ));
        }
        let flags = raw[0];
        let ht_code = (flags >> 6) & 0x01;
        let header_type = if ht_code == 0 {
            ReticulumHeaderType::Type1
        } else {
            ReticulumHeaderType::Type2
        };
        let pt_code = flags & 0x03;
        let packet_type = match pt_code {
            0 => ReticulumPacketType::Data,
            1 => ReticulumPacketType::Announce,
            2 => ReticulumPacketType::LinkRequest,
            3 => ReticulumPacketType::Proof,
            _ => unreachable!(),
        };
        let hops = raw[1];
        let mut cursor = 2usize;
        let transport_id = if header_type == ReticulumHeaderType::Type2 {
            if raw.len() < RNS_HEADER_TYPE_2_OVERHEAD {
                return Err(TransportError::InvalidFrame(
                    "Reticulum Type2 packet shorter than 35 B".to_string(),
                ));
            }
            let mut tid = [0u8; RNS_DEST_HASH_LEN];
            tid.copy_from_slice(&raw[cursor..cursor + RNS_DEST_HASH_LEN]);
            cursor += RNS_DEST_HASH_LEN;
            Some(tid)
        } else {
            None
        };
        let mut destination_hash = [0u8; RNS_DEST_HASH_LEN];
        destination_hash.copy_from_slice(&raw[cursor..cursor + RNS_DEST_HASH_LEN]);
        cursor += RNS_DEST_HASH_LEN;
        let context = raw[cursor];
        cursor += 1;
        Ok(Self {
            header_type,
            packet_type,
            hops,
            transport_id,
            destination_hash,
            context,
            payload: raw[cursor..].to_vec(),
        })
    }
}

/// Cryptographically verifiable node announce (`enc_pub || sig_pub || random_hash || signature`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReticulumAnnounce {
    pub destination_hash: [u8; RNS_DEST_HASH_LEN],
    pub enc_pub: [u8; 32],
    pub sig_pub: [u8; 32],
    pub random_hash: [u8; 10],
    pub signature: [u8; 64],
}

impl ReticulumAnnounce {
    pub fn sign(enc_pub: [u8; 32], signing_key: &SigningKey, random_hash: [u8; 10]) -> Self {
        let sig_pub = signing_key.verifying_key().to_bytes();
        let destination_hash = reticulum_destination_hash(&enc_pub, &sig_pub);
        let mut signed_data = Vec::with_capacity(90);
        signed_data.extend_from_slice(&destination_hash);
        signed_data.extend_from_slice(&enc_pub);
        signed_data.extend_from_slice(&sig_pub);
        signed_data.extend_from_slice(&random_hash);
        let signature = signing_key.sign(&signed_data).to_bytes();
        Self {
            destination_hash,
            enc_pub,
            sig_pub,
            random_hash,
            signature,
        }
    }

    pub fn verify(&self) -> Result<(), TransportError> {
        let expected_dest = reticulum_destination_hash(&self.enc_pub, &self.sig_pub);
        if expected_dest != self.destination_hash {
            return Err(TransportError::InvalidFrame(
                "Reticulum announce destination hash mismatch".to_string(),
            ));
        }
        let vk = VerifyingKey::from_bytes(&self.sig_pub).map_err(|_| {
            TransportError::InvalidFrame("invalid Ed25519 announce pubkey".to_string())
        })?;
        let mut signed_data = Vec::with_capacity(90);
        signed_data.extend_from_slice(&self.destination_hash);
        signed_data.extend_from_slice(&self.enc_pub);
        signed_data.extend_from_slice(&self.sig_pub);
        signed_data.extend_from_slice(&self.random_hash);
        let sig = Signature::from_bytes(&self.signature);
        vk.verify_strict(&signed_data, &sig).map_err(|_| {
            TransportError::InvalidFrame("Reticulum announce Ed25519 signature invalid".to_string())
        })
    }
}

/// Multi-hop route entry learned from verified Reticulum announces.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteEntry {
    pub destination_hash: [u8; RNS_DEST_HASH_LEN],
    pub next_hop_interface: String,
    pub next_hop_transport_id: Option<[u8; RNS_DEST_HASH_LEN]>,
    pub hop_count: u8,
    pub enc_pub: [u8; 32],
}

/// Multi-hop Reticulum routing & deduplication engine across heterogeneous physical interfaces.
pub struct ReticulumRouter {
    local_transport_id: [u8; RNS_DEST_HASH_LEN],
    routes: HashMap<[u8; RNS_DEST_HASH_LEN], RouteEntry>,
    route_order: VecDeque<[u8; RNS_DEST_HASH_LEN]>,
    max_routes: usize,
    seen_hashes: VecDeque<[u8; 32]>,
    seen_announces: VecDeque<[u8; 32]>,
    max_seen: usize,
}

impl ReticulumRouter {
    pub fn new(local_transport_id: [u8; RNS_DEST_HASH_LEN]) -> Self {
        Self {
            local_transport_id,
            routes: HashMap::new(),
            route_order: VecDeque::new(),
            max_routes: RNS_MAX_ROUTES,
            seen_hashes: VecDeque::with_capacity(1024),
            seen_announces: VecDeque::with_capacity(1024),
            max_seen: 1024,
        }
    }

    pub fn with_max_routes(mut self, max_routes: usize) -> Self {
        self.max_routes = max_routes.max(1);
        self
    }

    pub fn route_count(&self) -> usize {
        self.routes.len()
    }

    fn announce_dedup_hash(announce: &ReticulumAnnounce) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(announce.destination_hash);
        hasher.update(announce.enc_pub);
        hasher.update(announce.sig_pub);
        hasher.update(announce.random_hash);
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    pub fn ingest_announce(
        &mut self,
        announce: &ReticulumAnnounce,
        via_interface: impl Into<String>,
        via_relay: Option<[u8; RNS_DEST_HASH_LEN]>,
        hops: u8,
    ) -> Result<(), TransportError> {
        announce.verify()?;
        if hops >= RNS_MAX_HOPS {
            return Err(TransportError::InvalidFrame(
                "Reticulum announce hop ceiling reached".to_string(),
            ));
        }
        let announce_hash = Self::announce_dedup_hash(announce);
        if self.seen_announces.contains(&announce_hash) {
            return Ok(());
        }
        if self.seen_announces.len() >= self.max_seen {
            self.seen_announces.pop_front();
        }
        self.seen_announces.push_back(announce_hash);

        let next_hops = hops + 1;
        let existing_hop_count = self
            .routes
            .get(&announce.destination_hash)
            .map(|e| e.hop_count);
        let should_update = match existing_hop_count {
            Some(existing_hops) => next_hops < existing_hops,
            None => true,
        };
        if should_update {
            if existing_hop_count.is_none() {
                while self.routes.len() >= self.max_routes {
                    let Some(oldest) = self.route_order.pop_front() else {
                        break;
                    };
                    self.routes.remove(&oldest);
                }
                self.route_order.push_back(announce.destination_hash);
            }
            self.routes.insert(
                announce.destination_hash,
                RouteEntry {
                    destination_hash: announce.destination_hash,
                    next_hop_interface: via_interface.into(),
                    next_hop_transport_id: via_relay,
                    hop_count: next_hops,
                    enc_pub: announce.enc_pub,
                },
            );
        }
        Ok(())
    }

    pub fn lookup_route(&self, dest: &[u8; RNS_DEST_HASH_LEN]) -> Option<&RouteEntry> {
        self.routes.get(dest)
    }

    /// Processes an incoming packet for local delivery vs multi-hop forwarding with loop deduplication.
    pub fn route_incoming(
        &mut self,
        packet: &ReticulumPacket,
        local_dest: &[u8; RNS_DEST_HASH_LEN],
    ) -> Result<RouteAction, TransportError> {
        let ph = packet.packet_hash();
        if self.seen_hashes.contains(&ph) {
            return Ok(RouteAction::DropDuplicate);
        }
        if self.seen_hashes.len() >= self.max_seen {
            self.seen_hashes.pop_front();
        }
        self.seen_hashes.push_back(ph);

        if &packet.destination_hash == local_dest {
            return Ok(RouteAction::DeliverLocal);
        }
        if packet.hops >= RNS_MAX_HOPS {
            return Ok(RouteAction::DropHopLimit);
        }
        let Some(route) = self.routes.get(&packet.destination_hash) else {
            return Ok(RouteAction::DropNoRoute);
        };
        let mut forwarded = packet.clone();
        forwarded.hops += 1;
        forwarded.header_type = ReticulumHeaderType::Type2;
        forwarded.transport_id = Some(
            route
                .next_hop_transport_id
                .unwrap_or(self.local_transport_id),
        );
        Ok(RouteAction::Forward {
            via_interface: route.next_hop_interface.clone(),
            packet: forwarded,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RouteAction {
    DeliverLocal,
    Forward {
        via_interface: String,
        packet: ReticulumPacket,
    },
    DropDuplicate,
    DropHopLimit,
    DropNoRoute,
}
