//! Canonical `AIP-v2-BIN` binary codec (`#![no_std]`, zero heap allocation for bounded wire frames).
//!
//! Covers all 6 AEGIS compact handle kinds (`@sym`, `@ev`, `@fold`, `@obl`, `@art`, `@patch`)
//! with `4..=32` raw bytes (`8..=64` lowercase hex), plus fixed-budget machine frames:
//! - `HeartbeatFrame`: 15 B plaintext (`<= 41 B` Noise, `51 B` w/ RS)
//! - `CompactTaskFrame`: `<= 54 B` plaintext (`<= 80 B` Noise, `<= 100 B` w/ RS(100,80))
//! - `TeamBoardDeltaFrame`: `<= 50 B` plaintext for 1 changed task (`<= 76 B` Noise, `<= 96 B` w/ RS)
//! - `AuditVoteFrame`: 39 B plaintext (`65 B` Noise, `129 B` Noise + Ed25519)
//! - `AuditConsensusVerdictFrame`: 38 B plaintext (`64 B` Noise, `128 B` Noise + Ed25519)
//! - `FullEnvelopeView` / `FullEnvelopeRecord`: lossless 1:1 parity with Python `CompactHandleEnvelope`.

use crate::error::WireError;
use heapless::Vec as HVec;

/// Maximum wire bytes of an `AIP-v2` envelope matching Python's 8 KiB cap.
pub const MAX_AIP_WIRE_BYTES: usize = 8_192;
/// Maximum handles per compact RF task frame.
pub const MAX_COMPACT_HANDLES: usize = 16;
/// Maximum resource hashes per compact RF task frame.
pub const MAX_COMPACT_RESOURCES: usize = 16;
/// Maximum metric deltas per compact RF task frame.
pub const MAX_COMPACT_METRICS: usize = 16;
/// Maximum changed tasks per compact RF `TeamBoardDeltaFrame`.
pub const MAX_DELTA_TASKS: usize = 16;

/// Canonical message type tags encoded in the upper 3 bits of byte 0.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MsgType {
    Heartbeat = 0,
    TaskDelegation = 1,
    TeamBoardDelta = 2,
    AuditVote = 3,
    AuditConsensusVerdict = 4,
    FullEnvelope = 5,
}

impl MsgType {
    #[inline]
    pub fn from_code(code: u8) -> Result<Self, WireError> {
        match code {
            0 => Ok(Self::Heartbeat),
            1 => Ok(Self::TaskDelegation),
            2 => Ok(Self::TeamBoardDelta),
            3 => Ok(Self::AuditVote),
            4 => Ok(Self::AuditConsensusVerdict),
            5 => Ok(Self::FullEnvelope),
            _ => Err(WireError::InvalidProtocolVersion),
        }
    }
}

/// All 6 canonical AEGIS compact handle kinds matching `aegis_cognition/team_protocol.py`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum HandleKind {
    Sym = 0,
    Ev = 1,
    Fold = 2,
    Obl = 3,
    Art = 4,
    Patch = 5,
}

impl HandleKind {
    /// Returns the canonical ASCII prefix (including leading `@` and trailing `:`).
    #[inline]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Sym => "@sym:",
            Self::Ev => "@ev:",
            Self::Fold => "@fold:",
            Self::Obl => "@obl:",
            Self::Art => "@art:",
            Self::Patch => "@patch:",
        }
    }

    #[inline]
    pub const fn from_code(code: u8) -> Result<Self, WireError> {
        match code {
            0 => Ok(Self::Sym),
            1 => Ok(Self::Ev),
            2 => Ok(Self::Fold),
            3 => Ok(Self::Obl),
            4 => Ok(Self::Art),
            5 => Ok(Self::Patch),
            _ => Err(WireError::InvalidHandle),
        }
    }
}

/// Task status enum matching `SharedTaskDeltaBoard` (`pending`, `in_progress`, `blocked`, `completed`, `failed`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TaskStatus {
    Pending = 0,
    InProgress = 1,
    Blocked = 2,
    Completed = 3,
    Failed = 4,
}

impl TaskStatus {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InProgress => "in_progress",
            Self::Blocked => "blocked",
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }

    #[inline]
    pub fn parse_str(s: &str) -> Result<Self, WireError> {
        match s {
            "pending" => Ok(Self::Pending),
            "in_progress" => Ok(Self::InProgress),
            "blocked" => Ok(Self::Blocked),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            _ => Err(WireError::InvalidField),
        }
    }

    #[inline]
    pub const fn from_code(code: u8) -> Result<Self, WireError> {
        match code {
            0 => Ok(Self::Pending),
            1 => Ok(Self::InProgress),
            2 => Ok(Self::Blocked),
            3 => Ok(Self::Completed),
            4 => Ok(Self::Failed),
            _ => Err(WireError::InvalidField),
        }
    }
}

/// `CompactHandleEnvelope` kind matching Python `_AIP_KINDS`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AipKind {
    TaskClaim = 0,
    LeaseUpdate = 1,
    DeltaPublish = 2,
    ObligationUpdate = 3,
    Heartbeat = 4,
}

impl AipKind {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TaskClaim => "TASK_CLAIM",
            Self::LeaseUpdate => "LEASE_UPDATE",
            Self::DeltaPublish => "DELTA_PUBLISH",
            Self::ObligationUpdate => "OBLIGATION_UPDATE",
            Self::Heartbeat => "HEARTBEAT",
        }
    }

    #[inline]
    pub fn parse_str(s: &str) -> Result<Self, WireError> {
        match s {
            "TASK_CLAIM" => Ok(Self::TaskClaim),
            "LEASE_UPDATE" => Ok(Self::LeaseUpdate),
            "DELTA_PUBLISH" => Ok(Self::DeltaPublish),
            "OBLIGATION_UPDATE" => Ok(Self::ObligationUpdate),
            "HEARTBEAT" => Ok(Self::Heartbeat),
            _ => Err(WireError::InvalidField),
        }
    }

    #[inline]
    pub const fn from_code(code: u8) -> Result<Self, WireError> {
        match code {
            0 => Ok(Self::TaskClaim),
            1 => Ok(Self::LeaseUpdate),
            2 => Ok(Self::DeltaPublish),
            3 => Ok(Self::ObligationUpdate),
            4 => Ok(Self::Heartbeat),
            _ => Err(WireError::InvalidField),
        }
    }
}

/// Binary representation of one typed content-addressed handle (`4..=32` raw bytes).
///
/// Wire layout: `[1 B tag = (kind_3b << 5) | (raw_len - 1) & 0x1F] || [raw_len bytes]`.
/// For standard 24-hex (12-byte) BLAKE2b handles, total wire size is `13 B` (vs `28 B` ASCII).
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CompactHandle {
    pub kind: HandleKind,
    raw_len: u8,
    bytes: [u8; 32],
}

impl core::fmt::Debug for CompactHandle {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut s = heapless::String::<80>::new();
        let _ = self.write_str_handle(&mut s);
        f.write_str(s.as_str())
    }
}

impl CompactHandle {
    /// Constructs a handle from raw digest bytes (`4..=32` bytes).
    pub fn from_raw(kind: HandleKind, raw: &[u8]) -> Result<Self, WireError> {
        if !(4..=32).contains(&raw.len()) {
            return Err(WireError::InvalidHandle);
        }
        let mut bytes = [0u8; 32];
        bytes[..raw.len()].copy_from_slice(raw);
        Ok(Self {
            kind,
            raw_len: raw.len() as u8,
            bytes,
        })
    }

    /// Parses canonical `@kind:<8..=64 lowercase hex>` handle text into binary `CompactHandle`.
    pub fn from_str_handle(text: &str) -> Result<Self, WireError> {
        if text.len() > 96 {
            return Err(invalid_handle());
        }
        let (kind, digest_hex) = if let Some(rest) = text.strip_prefix("@sym:") {
            (HandleKind::Sym, rest)
        } else if let Some(rest) = text.strip_prefix("@ev:") {
            (HandleKind::Ev, rest)
        } else if let Some(rest) = text.strip_prefix("@fold:") {
            (HandleKind::Fold, rest)
        } else if let Some(rest) = text.strip_prefix("@obl:") {
            (HandleKind::Obl, rest)
        } else if let Some(rest) = text.strip_prefix("@art:") {
            (HandleKind::Art, rest)
        } else if let Some(rest) = text.strip_prefix("@patch:") {
            (HandleKind::Patch, rest)
        } else {
            return Err(invalid_handle());
        };

        let hex_bytes = digest_hex.as_bytes();
        let hex_len = hex_bytes.len();
        if !(8..=64).contains(&hex_len) || !hex_len.is_multiple_of(2) {
            return Err(invalid_handle());
        }
        let mut raw = [0u8; 32];
        let raw_len = hex_len / 2;
        let (pairs, _) = hex_bytes.as_chunks::<2>();
        let mut bad = 0u8;
        for (dst, &[hi_ch, lo_ch]) in raw[..raw_len].iter_mut().zip(pairs.iter()) {
            let hi = HEX_NIBBLE_LUT[hi_ch as usize];
            let lo = HEX_NIBBLE_LUT[lo_ch as usize];
            bad |= hi | lo;
            *dst = (hi << 4) | lo;
        }
        if (bad & 0x80) != 0 {
            return Err(invalid_handle());
        }
        Ok(Self {
            kind,
            raw_len: raw_len as u8,
            bytes: raw,
        })
    }

    /// Returns the raw digest slice (`4..=32` bytes).
    #[inline]
    pub fn raw_bytes(&self) -> &[u8] {
        &self.bytes[..self.raw_len as usize]
    }

    /// Encoded binary byte count (`1 + raw_len`).
    #[inline]
    pub const fn encoded_len(&self) -> usize {
        1 + self.raw_len as usize
    }

    /// Formats canonical `@kind:<lowercase hex>` without allocation.
    pub fn write_str_handle(&self, out: &mut impl core::fmt::Write) -> core::fmt::Result {
        out.write_str(self.kind.prefix())?;
        let raw = self.raw_bytes();
        let mut hex_buf = [0u8; 64];
        let hex_len = raw.len() * 2;
        let (hex_pairs, _) = hex_buf[..hex_len].as_chunks_mut::<2>();
        for (dst, &b) in hex_pairs.iter_mut().zip(raw.iter()) {
            dst[0] = HEX_LOWER_DIGITS[(b >> 4) as usize];
            dst[1] = HEX_LOWER_DIGITS[(b & 0x0F) as usize];
        }
        if let Ok(hex_str) = core::str::from_utf8(&hex_buf[..hex_len]) {
            out.write_str(hex_str)
        } else {
            Err(core::fmt::Error)
        }
    }

    #[cfg(feature = "alloc")]
    /// Formats canonical `@kind:<lowercase hex>` as an owned `String`.
    pub fn to_string_handle(&self) -> alloc::string::String {
        let mut s = alloc::string::String::with_capacity(
            self.kind.prefix().len() + self.raw_len as usize * 2,
        );
        let _ = self.write_str_handle(&mut s);
        s
    }

    /// Encodes `CompactHandle` into `out` and returns written byte length.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        let needed = self.encoded_len();
        if out.len() < needed {
            return Err(WireError::BufferTooSmall);
        }
        let len_m1 = self.raw_len - 1;
        out[0] = ((self.kind as u8) << 5) | (len_m1 & 0x1F);
        out[1..needed].copy_from_slice(self.raw_bytes());
        Ok(needed)
    }

    /// Decodes a `CompactHandle` from the start of `input`, returning `(handle, bytes_consumed)`.
    pub fn decode(input: &[u8]) -> Result<(Self, usize), WireError> {
        let &tag = input.first().ok_or(WireError::Truncated)?;
        let kind = HandleKind::from_code(tag >> 5)?;
        let raw_len = ((tag & 0x1F) + 1) as usize;
        if !(4..=32).contains(&raw_len) {
            return Err(WireError::InvalidHandle);
        }
        if input.len() < 1 + raw_len {
            return Err(WireError::Truncated);
        }
        let handle = Self::from_raw(kind, &input[1..1 + raw_len])?;
        Ok((handle, 1 + raw_len))
    }
}

const HEX_LOWER_DIGITS: [u8; 16] = *b"0123456789abcdef";

const HEX_NIBBLE_LUT: [u8; 256] = {
    let mut lut = [0x80u8; 256];
    let mut i = b'0';
    while i <= b'9' {
        lut[i as usize] = i - b'0';
        i += 1;
    }
    let mut j = b'a';
    while j <= b'f' {
        lut[j as usize] = j - b'a' + 10;
        j += 1;
    }
    lut
};

#[cold]
#[inline(never)]
const fn invalid_handle() -> WireError {
    WireError::InvalidHandle
}

#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
const fn invalid_field() -> WireError {
    WireError::InvalidField
}

#[cfg(feature = "alloc")]
#[cold]
#[inline(never)]
const fn buffer_too_small() -> WireError {
    WireError::BufferTooSmall
}

/// Derives a deterministic 4-byte short ID from a string identifier via BLAKE3.
#[inline]
pub fn short_id_u32(name: &str) -> u32 {
    let digest = blake3::hash(name.as_bytes());
    let b = digest.as_bytes();
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// Derives a deterministic 2-byte short ID from an agent/auditor identifier via BLAKE3.
#[inline]
pub fn short_id_u16(name: &str) -> u16 {
    let digest = blake3::hash(name.as_bytes());
    let b = digest.as_bytes();
    u16::from_be_bytes([b[0], b[1]])
}

/// Derives an 8-byte content-addressed resource hash via BLAKE3.
#[inline]
pub fn resource_hash_u64(resource_key: &str) -> [u8; 8] {
    let digest = blake3::hash(resource_key.as_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest.as_bytes()[..8]);
    out
}

/// Fixed 15-byte plaintext Heartbeat / `since_seq` poll frame (`41 B` w/ Noise).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeartbeatFrame {
    pub status: TaskStatus,
    pub run_short_id: u32,
    pub agent_short_id: u16,
    pub task_id: u16,
    pub since_seq: u16,
    pub goal_revision: u8,
    pub goal_round: u8,
    pub lease_fence: u8,
    pub ttl_deciseconds_bucket: u8,
}

impl HeartbeatFrame {
    /// Exact encoded plaintext byte length (`15 B`, yielding `41 B` with 26B Noise framing).
    pub const WIRE_LEN: usize = 15;

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        if out.len() < Self::WIRE_LEN {
            return Err(WireError::BufferTooSmall);
        }
        if self.task_id == 0 || self.goal_revision == 0 || self.goal_round == 0 {
            return Err(WireError::InvalidField);
        }
        out[0] = ((MsgType::Heartbeat as u8) << 5) | ((self.status as u8) & 0x0F);
        out[1..5].copy_from_slice(&self.run_short_id.to_be_bytes());
        out[5..7].copy_from_slice(&self.agent_short_id.to_be_bytes());
        out[7..9].copy_from_slice(&self.task_id.to_be_bytes());
        out[9..11].copy_from_slice(&self.since_seq.to_be_bytes());
        out[11] = self.goal_revision;
        out[12] = self.goal_round;
        out[13] = self.lease_fence;
        out[14] = self.ttl_deciseconds_bucket;
        Ok(Self::WIRE_LEN)
    }

    pub fn decode(input: &[u8]) -> Result<Self, WireError> {
        if input.len() < Self::WIRE_LEN {
            return Err(WireError::Truncated);
        }
        if input.len() > Self::WIRE_LEN {
            return Err(WireError::TrailingBytes);
        }
        if MsgType::from_code(input[0] >> 5)? != MsgType::Heartbeat {
            return Err(WireError::InvalidProtocolVersion);
        }
        let status = TaskStatus::from_code(input[0] & 0x0F)?;
        let task_id = u16::from_be_bytes([input[7], input[8]]);
        let goal_revision = input[11];
        let goal_round = input[12];
        if task_id == 0 || goal_revision == 0 || goal_round == 0 {
            return Err(WireError::InvalidField);
        }
        Ok(Self {
            status,
            run_short_id: u32::from_be_bytes([input[1], input[2], input[3], input[4]]),
            agent_short_id: u16::from_be_bytes([input[5], input[6]]),
            task_id,
            since_seq: u16::from_be_bytes([input[9], input[10]]),
            goal_revision,
            goal_round,
            lease_fence: input[13],
            ttl_deciseconds_bucket: input[14],
        })
    }
}

/// Compact metric entry inside `CompactTaskFrame` (`3 B`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactMetricDelta {
    pub metric_id: u8,
    pub delta: i16,
}

/// Ultra-compact `AIP-v2-BIN` task delegation frame (`54 B` plaintext for 2x 12B handles + 1 res + 1 metric -> `80 B` w/ Noise, `100 B` w/ RS(100,80)).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompactTaskFrame {
    pub aip_kind: AipKind,
    pub status: TaskStatus,
    pub run_short_id: u32,
    pub sender_short_id: u16,
    pub recipient_short_id: u16,
    pub task_id: u64,
    pub delta_seq: u64,
    pub goal_revision: u32,
    pub goal_round: u32,
    pub handles: HVec<CompactHandle, MAX_COMPACT_HANDLES>,
    pub resource_hashes: HVec<[u8; 8], MAX_COMPACT_RESOURCES>,
    pub metric_deltas: HVec<CompactMetricDelta, MAX_COMPACT_METRICS>,
}

impl CompactTaskFrame {
    /// Encodes into `out`, returning written byte length.
    ///
    /// For standard delegation (`task_id <= 127`, `delta_seq <= 16383`, `grev/grnd <= 127`,
    /// 2x 12B handles, 1 res hash, 1 metric), encoded length is `53..=54 B` (`<= 80 B` Noise).
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        if self.task_id == 0 || self.goal_revision == 0 || self.goal_round == 0 {
            return Err(WireError::InvalidField);
        }
        let mut cursor = 0usize;
        let packed_kind_status = (self.aip_kind as u8) * 5 + (self.status as u8);
        write_u8(
            out,
            &mut cursor,
            ((MsgType::TaskDelegation as u8) << 5) | (packed_kind_status & 0x1F),
        )?;
        write_bytes(out, &mut cursor, &self.run_short_id.to_be_bytes())?;
        write_bytes(out, &mut cursor, &self.sender_short_id.to_be_bytes())?;
        write_bytes(out, &mut cursor, &self.recipient_short_id.to_be_bytes())?;
        write_uvarint(out, &mut cursor, self.task_id)?;
        write_uvarint(out, &mut cursor, self.delta_seq)?;
        write_uvarint(out, &mut cursor, u64::from(self.goal_revision))?;
        write_uvarint(out, &mut cursor, u64::from(self.goal_round))?;

        write_u8(out, &mut cursor, self.handles.len() as u8)?;
        for handle in &self.handles {
            let n = handle.encode(&mut out[cursor..])?;
            cursor += n;
        }
        write_u8(out, &mut cursor, self.resource_hashes.len() as u8)?;
        for res in &self.resource_hashes {
            write_bytes(out, &mut cursor, res)?;
        }
        write_u8(out, &mut cursor, self.metric_deltas.len() as u8)?;
        for m in &self.metric_deltas {
            write_u8(out, &mut cursor, m.metric_id)?;
            write_bytes(out, &mut cursor, &m.delta.to_be_bytes())?;
        }
        Ok(cursor)
    }

    /// Decodes a canonical `CompactTaskFrame` from `input`.
    pub fn decode(input: &[u8]) -> Result<Self, WireError> {
        let mut cursor = 0usize;
        let tag = read_u8(input, &mut cursor)?;
        if MsgType::from_code(tag >> 5)? != MsgType::TaskDelegation {
            return Err(WireError::InvalidProtocolVersion);
        }
        let ks = tag & 0x1F;
        if ks >= 25 {
            return Err(WireError::InvalidField);
        }
        let aip_kind = AipKind::from_code(ks / 5)?;
        let status = TaskStatus::from_code(ks % 5)?;
        let run_short_id = read_u32_be(input, &mut cursor)?;
        let sender_short_id = read_u16_be(input, &mut cursor)?;
        let recipient_short_id = read_u16_be(input, &mut cursor)?;
        let task_id = read_uvarint(input, &mut cursor)?;
        let delta_seq = read_uvarint(input, &mut cursor)?;
        let goal_revision = u32::try_from(read_uvarint(input, &mut cursor)?)
            .map_err(|_| WireError::InvalidField)?;
        let goal_round = u32::try_from(read_uvarint(input, &mut cursor)?)
            .map_err(|_| WireError::InvalidField)?;
        if task_id == 0 || goal_revision == 0 || goal_round == 0 {
            return Err(WireError::InvalidField);
        }

        let handle_cnt = read_u8(input, &mut cursor)? as usize;
        if handle_cnt > MAX_COMPACT_HANDLES {
            return Err(WireError::InvalidField);
        }
        let mut handles = HVec::new();
        for _ in 0..handle_cnt {
            let (h, consumed) = CompactHandle::decode(&input[cursor..])?;
            cursor += consumed;
            handles.push(h).map_err(|_| WireError::BufferTooSmall)?;
        }

        let res_cnt = read_u8(input, &mut cursor)? as usize;
        if res_cnt > MAX_COMPACT_RESOURCES {
            return Err(WireError::InvalidField);
        }
        let mut resource_hashes = HVec::new();
        for _ in 0..res_cnt {
            let mut rh = [0u8; 8];
            let slice = read_slice(input, &mut cursor, 8)?;
            rh.copy_from_slice(slice);
            resource_hashes
                .push(rh)
                .map_err(|_| WireError::BufferTooSmall)?;
        }

        let metric_cnt = read_u8(input, &mut cursor)? as usize;
        if metric_cnt > MAX_COMPACT_METRICS {
            return Err(WireError::InvalidField);
        }
        let mut metric_deltas = HVec::new();
        for _ in 0..metric_cnt {
            let metric_id = read_u8(input, &mut cursor)?;
            let delta =
                i16::from_be_bytes([read_u8(input, &mut cursor)?, read_u8(input, &mut cursor)?]);
            metric_deltas
                .push(CompactMetricDelta { metric_id, delta })
                .map_err(|_| WireError::BufferTooSmall)?;
        }

        if cursor != input.len() {
            return Err(WireError::TrailingBytes);
        }
        Ok(Self {
            aip_kind,
            status,
            run_short_id,
            sender_short_id,
            recipient_short_id,
            task_id,
            delta_seq,
            goal_revision,
            goal_round,
            handles,
            resource_hashes,
            metric_deltas,
        })
    }
}

/// One changed task inside a compact `TeamBoardDeltaFrame` (`since_seq` sync).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TeamBoardDeltaTask {
    pub task_id: u16,
    pub status: TaskStatus,
    pub lease_fence_token: u8,
    pub owner_short_id: u16,
    pub updated_seq: u16,
    pub blocked_by: HVec<u16, 8>,
    pub blocks: HVec<u16, 8>,
    pub handles: HVec<CompactHandle, 8>,
    pub resource_hashes: HVec<[u8; 8], 8>,
}

/// Incremental `TeamBoardDelta` frame (`<= 50 B` plaintext for 1 changed task -> `<= 76 B` Noise).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TeamBoardDeltaFrame {
    pub latest_seq: u16,
    pub oldest_retained_seq: u16,
    pub resync_required: bool,
    pub changed_tasks: HVec<TeamBoardDeltaTask, MAX_DELTA_TASKS>,
}

impl TeamBoardDeltaFrame {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        let mut cursor = 0usize;
        let flags = if self.resync_required { 1u8 } else { 0u8 };
        write_u8(
            out,
            &mut cursor,
            ((MsgType::TeamBoardDelta as u8) << 5) | flags,
        )?;
        write_bytes(out, &mut cursor, &self.latest_seq.to_be_bytes())?;
        write_bytes(out, &mut cursor, &self.oldest_retained_seq.to_be_bytes())?;
        write_u8(out, &mut cursor, self.changed_tasks.len() as u8)?;

        for task in &self.changed_tasks {
            if task.task_id == 0 || task.lease_fence_token > 31 {
                return Err(WireError::InvalidField);
            }
            write_bytes(out, &mut cursor, &task.task_id.to_be_bytes())?;
            let status_fence = ((task.status as u8) << 5) | (task.lease_fence_token & 0x1F);
            write_u8(out, &mut cursor, status_fence)?;
            write_bytes(out, &mut cursor, &task.owner_short_id.to_be_bytes())?;
            write_bytes(out, &mut cursor, &task.updated_seq.to_be_bytes())?;
            if task.blocked_by.len() > 8
                || task.blocks.len() > 8
                || task.handles.len() > 8
                || task.resource_hashes.len() > 8
            {
                return Err(WireError::InvalidField);
            }
            let deps_cnt = ((task.blocked_by.len() as u8) << 4) | (task.blocks.len() as u8);
            write_u8(out, &mut cursor, deps_cnt)?;
            let hr_cnt = ((task.handles.len() as u8) << 4) | (task.resource_hashes.len() as u8);
            write_u8(out, &mut cursor, hr_cnt)?;
            for &dep in &task.blocked_by {
                write_bytes(out, &mut cursor, &dep.to_be_bytes())?;
            }
            for &blk in &task.blocks {
                write_bytes(out, &mut cursor, &blk.to_be_bytes())?;
            }
            for h in &task.handles {
                let n = h.encode(&mut out[cursor..])?;
                cursor += n;
            }
            for r in &task.resource_hashes {
                write_bytes(out, &mut cursor, r)?;
            }
        }
        Ok(cursor)
    }

    pub fn decode(input: &[u8]) -> Result<Self, WireError> {
        let mut cursor = 0usize;
        let tag = read_u8(input, &mut cursor)?;
        if MsgType::from_code(tag >> 5)? != MsgType::TeamBoardDelta {
            return Err(WireError::InvalidProtocolVersion);
        }
        let flags = tag & 0x1F;
        if flags > 1 {
            return Err(WireError::InvalidField);
        }
        let resync_required = flags == 1;
        let latest_seq = read_u16_be(input, &mut cursor)?;
        let oldest_retained_seq = read_u16_be(input, &mut cursor)?;
        let task_cnt = read_u8(input, &mut cursor)? as usize;
        if task_cnt > MAX_DELTA_TASKS {
            return Err(WireError::InvalidField);
        }
        let mut changed_tasks = HVec::new();
        for _ in 0..task_cnt {
            let task_id = read_u16_be(input, &mut cursor)?;
            if task_id == 0 {
                return Err(WireError::InvalidField);
            }
            let sf = read_u8(input, &mut cursor)?;
            let status = TaskStatus::from_code(sf >> 5)?;
            let lease_fence_token = sf & 0x1F;
            let owner_short_id = read_u16_be(input, &mut cursor)?;
            let updated_seq = read_u16_be(input, &mut cursor)?;
            let deps_cnt = read_u8(input, &mut cursor)?;
            let bb_cnt = (deps_cnt >> 4) as usize;
            let blk_cnt = (deps_cnt & 0x0F) as usize;
            let hr_cnt = read_u8(input, &mut cursor)?;
            let h_cnt = (hr_cnt >> 4) as usize;
            let r_cnt = (hr_cnt & 0x0F) as usize;
            if bb_cnt > 8 || blk_cnt > 8 || h_cnt > 8 || r_cnt > 8 {
                return Err(WireError::InvalidField);
            }
            let mut blocked_by = HVec::new();
            for _ in 0..bb_cnt {
                blocked_by
                    .push(read_u16_be(input, &mut cursor)?)
                    .map_err(|_| WireError::BufferTooSmall)?;
            }
            let mut blocks = HVec::new();
            for _ in 0..blk_cnt {
                blocks
                    .push(read_u16_be(input, &mut cursor)?)
                    .map_err(|_| WireError::BufferTooSmall)?;
            }
            let mut handles = HVec::new();
            for _ in 0..h_cnt {
                let (h, n) = CompactHandle::decode(&input[cursor..])?;
                cursor += n;
                handles.push(h).map_err(|_| WireError::BufferTooSmall)?;
            }
            let mut resource_hashes = HVec::new();
            for _ in 0..r_cnt {
                let mut rh = [0u8; 8];
                rh.copy_from_slice(read_slice(input, &mut cursor, 8)?);
                resource_hashes
                    .push(rh)
                    .map_err(|_| WireError::BufferTooSmall)?;
            }
            changed_tasks
                .push(TeamBoardDeltaTask {
                    task_id,
                    status,
                    lease_fence_token,
                    owner_short_id,
                    updated_seq,
                    blocked_by,
                    blocks,
                    handles,
                    resource_hashes,
                })
                .map_err(|_| WireError::BufferTooSmall)?;
        }
        if cursor != input.len() {
            return Err(WireError::TrailingBytes);
        }
        Ok(Self {
            latest_seq,
            oldest_retained_seq,
            resync_required,
            changed_tasks,
        })
    }
}

/// Finding severity for non-repudiable `AuditVoteFrame`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChallengeSeverity {
    FatalCounterexample = 0,
    UnprovenClaim = 1,
    MinorRisk = 2,
}

impl ChallengeSeverity {
    #[inline]
    pub const fn from_code(code: u8) -> Result<Self, WireError> {
        match code {
            0 => Ok(Self::FatalCounterexample),
            1 => Ok(Self::UnprovenClaim),
            2 => Ok(Self::MinorRisk),
            _ => Err(WireError::InvalidField),
        }
    }
}

/// Compact finding reference inside `AuditVoteFrame` (`9 B`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompactFindingRef {
    pub severity: ChallengeSeverity,
    pub detail_hash_8: [u8; 8],
}

/// Single independent auditor vote (`39 B` plaintext for 1 receipt & 0 findings -> `65 B` Noise -> `129 B` Noise+Ed25519).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditVoteFrame {
    pub approved: bool,
    pub auditor_short_id: u16,
    pub submission_digest: [u8; 32],
    pub verified_receipt_hashes: HVec<[u8; 4], 7>,
    pub findings: HVec<CompactFindingRef, 8>,
}

impl AuditVoteFrame {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        if self.verified_receipt_hashes.len() > 7 || self.findings.len() > 8 {
            return Err(WireError::InvalidField);
        }
        let mut cursor = 0usize;
        let has_findings = u8::from(!self.findings.is_empty());
        let tag = ((MsgType::AuditVote as u8) << 5)
            | (u8::from(self.approved) << 4)
            | (has_findings << 3)
            | (self.verified_receipt_hashes.len() as u8 & 0x07);
        write_u8(out, &mut cursor, tag)?;
        write_bytes(out, &mut cursor, &self.auditor_short_id.to_be_bytes())?;
        write_bytes(out, &mut cursor, &self.submission_digest)?;
        for rh in &self.verified_receipt_hashes {
            write_bytes(out, &mut cursor, rh)?;
        }
        if has_findings == 1 {
            write_u8(out, &mut cursor, self.findings.len() as u8)?;
            for f in &self.findings {
                write_u8(out, &mut cursor, f.severity as u8)?;
                write_bytes(out, &mut cursor, &f.detail_hash_8)?;
            }
        }
        Ok(cursor)
    }

    pub fn decode(input: &[u8]) -> Result<Self, WireError> {
        let mut cursor = 0usize;
        let tag = read_u8(input, &mut cursor)?;
        if MsgType::from_code(tag >> 5)? != MsgType::AuditVote {
            return Err(WireError::InvalidProtocolVersion);
        }
        let approved = ((tag >> 4) & 1) == 1;
        let has_findings = ((tag >> 3) & 1) == 1;
        let rcpt_cnt = (tag & 0x07) as usize;
        let auditor_short_id = read_u16_be(input, &mut cursor)?;
        let mut submission_digest = [0u8; 32];
        submission_digest.copy_from_slice(read_slice(input, &mut cursor, 32)?);
        let mut verified_receipt_hashes = HVec::new();
        for _ in 0..rcpt_cnt {
            let mut rh = [0u8; 4];
            rh.copy_from_slice(read_slice(input, &mut cursor, 4)?);
            verified_receipt_hashes
                .push(rh)
                .map_err(|_| WireError::BufferTooSmall)?;
        }
        let mut findings = HVec::new();
        if has_findings {
            let f_cnt = read_u8(input, &mut cursor)? as usize;
            if f_cnt == 0 || f_cnt > 8 {
                return Err(WireError::InvalidField);
            }
            for _ in 0..f_cnt {
                let severity = ChallengeSeverity::from_code(read_u8(input, &mut cursor)?)?;
                let mut detail_hash_8 = [0u8; 8];
                detail_hash_8.copy_from_slice(read_slice(input, &mut cursor, 8)?);
                findings
                    .push(CompactFindingRef {
                        severity,
                        detail_hash_8,
                    })
                    .map_err(|_| WireError::BufferTooSmall)?;
            }
        }
        if cursor != input.len() {
            return Err(WireError::TrailingBytes);
        }
        Ok(Self {
            approved,
            auditor_short_id,
            submission_digest,
            verified_receipt_hashes,
            findings,
        })
    }
}

/// Deterministic consensus status matching `ReconstructionObligationLedger`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditVerdictStatus {
    QuorumAdmitted = 0,
    VetoedCounterexample = 1,
    UnverifiedObligations = 2,
    QuorumRejected = 3,
}

impl AuditVerdictStatus {
    #[inline]
    pub const fn from_code(code: u8) -> Result<Self, WireError> {
        match code {
            0 => Ok(Self::QuorumAdmitted),
            1 => Ok(Self::VetoedCounterexample),
            2 => Ok(Self::UnverifiedObligations),
            3 => Ok(Self::QuorumRejected),
            _ => Err(WireError::InvalidField),
        }
    }
}

/// Consensus verdict frame (`38 B` plaintext -> `64 B` Noise -> `128 B` Noise + Ed25519).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditConsensusVerdictFrame {
    pub status: AuditVerdictStatus,
    pub admitted: bool,
    pub total_auditors: u8,
    pub required_quorum: u8,
    pub approved_votes: u8,
    pub veto_count: u8,
    pub missing_obligations_count: u8,
    pub ledger_digest: [u8; 32],
}

impl AuditConsensusVerdictFrame {
    /// Exact plaintext wire length (`38 B`).
    pub const WIRE_LEN: usize = 38;

    pub fn encode(&self, out: &mut [u8]) -> Result<usize, WireError> {
        if out.len() < Self::WIRE_LEN {
            return Err(WireError::BufferTooSmall);
        }
        if self.total_auditors == 0 || self.required_quorum == 0 {
            return Err(WireError::InvalidField);
        }
        out[0] = ((MsgType::AuditConsensusVerdict as u8) << 5)
            | (u8::from(self.admitted) << 4)
            | (self.status as u8 & 0x0F);
        out[1] = self.total_auditors;
        out[2] = self.required_quorum;
        out[3] = self.approved_votes;
        out[4] = self.veto_count;
        out[5] = self.missing_obligations_count;
        out[6..38].copy_from_slice(&self.ledger_digest);
        Ok(Self::WIRE_LEN)
    }

    pub fn decode(input: &[u8]) -> Result<Self, WireError> {
        if input.len() < Self::WIRE_LEN {
            return Err(WireError::Truncated);
        }
        if input.len() > Self::WIRE_LEN {
            return Err(WireError::TrailingBytes);
        }
        if MsgType::from_code(input[0] >> 5)? != MsgType::AuditConsensusVerdict {
            return Err(WireError::InvalidProtocolVersion);
        }
        let admitted = ((input[0] >> 4) & 1) == 1;
        let status = AuditVerdictStatus::from_code(input[0] & 0x0F)?;
        let total_auditors = input[1];
        let required_quorum = input[2];
        if total_auditors == 0 || required_quorum == 0 {
            return Err(WireError::InvalidField);
        }
        let mut ledger_digest = [0u8; 32];
        ledger_digest.copy_from_slice(&input[6..38]);
        Ok(Self {
            status,
            admitted,
            total_auditors,
            required_quorum,
            approved_votes: input[3],
            veto_count: input[4],
            missing_obligations_count: input[5],
            ledger_digest,
        })
    }
}

/// Lossless full-string binary representation of Python's `CompactHandleEnvelope` (`aegis-aip-v2`).
#[cfg(feature = "alloc")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FullEnvelopeRecord {
    pub run_id: alloc::string::String,
    pub sender_agent: alloc::string::String,
    pub recipient_agent: alloc::string::String,
    pub kind: AipKind,
    pub task_id: u64,
    pub delta_seq: u64,
    pub status: TaskStatus,
    pub handles: alloc::vec::Vec<CompactHandle>,
    pub touched_resources: alloc::vec::Vec<alloc::string::String>,
    pub metric_deltas: alloc::vec::Vec<(alloc::string::String, i64)>,
    pub goal_revision: u64,
    pub goal_round: u64,
}

#[cfg(feature = "alloc")]
impl FullEnvelopeRecord {
    /// Validates protocol invariants matching Python `CompactHandleEnvelope.validate()`.
    pub fn validate(&self) -> Result<(), WireError> {
        validate_bounded_id(&self.run_id, 128)?;
        validate_bounded_id(&self.sender_agent, 128)?;
        validate_bounded_id(&self.recipient_agent, 128)?;
        if self.task_id == 0 || self.goal_revision == 0 || self.goal_round == 0 {
            return Err(WireError::InvalidField);
        }
        if self.handles.len() > 64
            || self.touched_resources.len() > 256
            || self.metric_deltas.len() > 32
        {
            return Err(WireError::InvalidField);
        }
        for (i, h) in self.handles.iter().enumerate() {
            if self.handles[..i].contains(h) {
                return Err(WireError::InvalidField);
            }
        }
        for r in &self.touched_resources {
            validate_bounded_id(r, 512)?;
        }
        for (i, (k, _)) in self.metric_deltas.iter().enumerate() {
            validate_bounded_id(k, 64)?;
            if self.metric_deltas[..i].iter().any(|(prev, _)| prev == k) {
                return Err(WireError::InvalidField);
            }
        }
        Ok(())
    }

    /// Exact canonical encoded byte length of this record (without validating invariants).
    #[inline]
    fn encoded_wire_len(&self) -> usize {
        let mut total = 1usize
            + str_wire_len(&self.run_id)
            + str_wire_len(&self.sender_agent)
            + str_wire_len(&self.recipient_agent)
            + uvarint_len(self.task_id)
            + uvarint_len(self.delta_seq)
            + uvarint_len(self.goal_revision)
            + uvarint_len(self.goal_round)
            + uvarint_len(self.handles.len() as u64)
            + uvarint_len(self.touched_resources.len() as u64)
            + uvarint_len(self.metric_deltas.len() as u64);
        for h in &self.handles {
            total += h.encoded_len();
        }
        for r in &self.touched_resources {
            total += str_wire_len(r);
        }
        for (k, v) in &self.metric_deltas {
            total += str_wire_len(k) + svarint_len(*v);
        }
        total
    }

    /// Encodes full envelope canonically into `Vec<u8>` (`<= 8192 B`).
    pub fn encode_vec(&self) -> Result<alloc::vec::Vec<u8>, WireError> {
        self.validate()?;
        let total_len = self.encoded_wire_len();
        if total_len > MAX_AIP_WIRE_BYTES {
            return Err(buffer_too_small());
        }
        let mut out = alloc::vec::Vec::with_capacity(total_len);
        let ks = (self.kind as u8) * 5 + (self.status as u8);
        out.push(((MsgType::FullEnvelope as u8) << 5) | (ks & 0x1F));
        push_str(&mut out, &self.run_id);
        push_str(&mut out, &self.sender_agent);
        push_str(&mut out, &self.recipient_agent);
        push_uvarint(&mut out, self.task_id);
        push_uvarint(&mut out, self.delta_seq);
        push_uvarint(&mut out, self.goal_revision);
        push_uvarint(&mut out, self.goal_round);

        push_uvarint(&mut out, self.handles.len() as u64);
        for h in &self.handles {
            let len_m1 = h.raw_len - 1;
            out.push(((h.kind as u8) << 5) | (len_m1 & 0x1F));
            out.extend_from_slice(h.raw_bytes());
        }
        push_uvarint(&mut out, self.touched_resources.len() as u64);
        for r in &self.touched_resources {
            push_str(&mut out, r);
        }
        push_uvarint(&mut out, self.metric_deltas.len() as u64);
        for (k, v) in &self.metric_deltas {
            push_str(&mut out, k);
            push_svarint(&mut out, *v);
        }
        debug_assert_eq!(out.len(), total_len);
        Ok(out)
    }

    /// Decodes a canonical `FullEnvelopeRecord` from `input`.
    pub fn decode(input: &[u8]) -> Result<Self, WireError> {
        if input.is_empty() || input.len() > MAX_AIP_WIRE_BYTES {
            return Err(WireError::InvalidField);
        }
        let mut cursor = 0usize;
        let tag = read_u8(input, &mut cursor)?;
        if MsgType::from_code(tag >> 5)? != MsgType::FullEnvelope {
            return Err(WireError::InvalidProtocolVersion);
        }
        let ks = tag & 0x1F;
        if ks >= 25 {
            return Err(WireError::InvalidField);
        }
        let kind = AipKind::from_code(ks / 5)?;
        let status = TaskStatus::from_code(ks % 5)?;
        let run_id = read_string(input, &mut cursor, 128)?;
        let sender_agent = read_string(input, &mut cursor, 128)?;
        let recipient_agent = read_string(input, &mut cursor, 128)?;
        let task_id = read_uvarint(input, &mut cursor)?;
        let delta_seq = read_uvarint(input, &mut cursor)?;
        let goal_revision = read_uvarint(input, &mut cursor)?;
        let goal_round = read_uvarint(input, &mut cursor)?;

        let h_cnt = usize::try_from(read_uvarint(input, &mut cursor)?)
            .map_err(|_| WireError::InvalidField)?;
        if h_cnt > 64 {
            return Err(WireError::InvalidField);
        }
        let mut handles = alloc::vec::Vec::with_capacity(h_cnt);
        for _ in 0..h_cnt {
            let (h, n) = CompactHandle::decode(&input[cursor..])?;
            cursor += n;
            handles.push(h);
        }

        let r_cnt = usize::try_from(read_uvarint(input, &mut cursor)?)
            .map_err(|_| WireError::InvalidField)?;
        if r_cnt > 256 {
            return Err(WireError::InvalidField);
        }
        let mut touched_resources = alloc::vec::Vec::with_capacity(r_cnt);
        for _ in 0..r_cnt {
            touched_resources.push(read_string(input, &mut cursor, 512)?);
        }

        let m_cnt = usize::try_from(read_uvarint(input, &mut cursor)?)
            .map_err(|_| WireError::InvalidField)?;
        if m_cnt > 32 {
            return Err(WireError::InvalidField);
        }
        let mut metric_deltas = alloc::vec::Vec::with_capacity(m_cnt);
        for _ in 0..m_cnt {
            let k = read_string(input, &mut cursor, 64)?;
            let v = read_svarint(input, &mut cursor)?;
            metric_deltas.push((k, v));
        }

        if cursor != input.len() {
            return Err(WireError::TrailingBytes);
        }
        let rec = Self {
            run_id,
            sender_agent,
            recipient_agent,
            kind,
            task_id,
            delta_seq,
            status,
            handles,
            touched_resources,
            metric_deltas,
            goal_revision,
            goal_round,
        };
        rec.validate()?;
        Ok(rec)
    }
}

#[cfg(feature = "alloc")]
fn validate_bounded_id(s: &str, max_len: usize) -> Result<(), WireError> {
    if s.is_empty() || s.len() > max_len {
        return Err(invalid_field());
    }
    let bytes = s.as_bytes();
    if bytes.is_ascii() {
        for &b in bytes {
            if b == 0 || b == b' ' || (0x09..=0x0D).contains(&b) {
                return Err(invalid_field());
            }
        }
        return Ok(());
    }
    if s.chars().any(|c| c == '\0' || c.is_whitespace()) {
        return Err(invalid_field());
    }
    Ok(())
}

#[cfg(feature = "alloc")]
#[inline]
const fn uvarint_len(v: u64) -> usize {
    if v == 0 {
        1
    } else {
        ((64 - v.leading_zeros()) as usize).div_ceil(7)
    }
}

#[cfg(feature = "alloc")]
#[inline]
const fn svarint_len(v: i64) -> usize {
    uvarint_len(((v << 1) ^ (v >> 63)) as u64)
}

#[cfg(feature = "alloc")]
#[inline]
const fn str_wire_len(s: &str) -> usize {
    uvarint_len(s.len() as u64) + s.len()
}

#[cfg(feature = "alloc")]
#[inline]
fn push_uvarint(out: &mut alloc::vec::Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            return;
        }
    }
}

#[cfg(feature = "alloc")]
#[inline]
fn push_svarint(out: &mut alloc::vec::Vec<u8>, val: i64) {
    let zigzag = ((val << 1) ^ (val >> 63)) as u64;
    push_uvarint(out, zigzag);
}

#[cfg(feature = "alloc")]
#[inline]
fn push_str(out: &mut alloc::vec::Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    push_uvarint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

#[inline]
fn write_u8(out: &mut [u8], cursor: &mut usize, val: u8) -> Result<(), WireError> {
    if *cursor >= out.len() {
        return Err(WireError::BufferTooSmall);
    }
    out[*cursor] = val;
    *cursor += 1;
    Ok(())
}

#[inline]
fn write_bytes(out: &mut [u8], cursor: &mut usize, bytes: &[u8]) -> Result<(), WireError> {
    let end = cursor
        .checked_add(bytes.len())
        .ok_or(WireError::BufferTooSmall)?;
    if end > out.len() {
        return Err(WireError::BufferTooSmall);
    }
    out[*cursor..end].copy_from_slice(bytes);
    *cursor = end;
    Ok(())
}

#[inline]
fn write_uvarint(out: &mut [u8], cursor: &mut usize, mut val: u64) -> Result<(), WireError> {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        write_u8(out, cursor, byte)?;
        if val == 0 {
            return Ok(());
        }
    }
}

#[inline]
fn read_u8(input: &[u8], cursor: &mut usize) -> Result<u8, WireError> {
    if *cursor >= input.len() {
        return Err(WireError::Truncated);
    }
    let val = input[*cursor];
    *cursor += 1;
    Ok(val)
}

#[inline]
fn read_slice<'a>(input: &'a [u8], cursor: &mut usize, len: usize) -> Result<&'a [u8], WireError> {
    let end = cursor.checked_add(len).ok_or(WireError::Truncated)?;
    if end > input.len() {
        return Err(WireError::Truncated);
    }
    let slice = &input[*cursor..end];
    *cursor = end;
    Ok(slice)
}

#[inline]
fn read_u16_be(input: &[u8], cursor: &mut usize) -> Result<u16, WireError> {
    let s = read_slice(input, cursor, 2)?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

#[inline]
fn read_u32_be(input: &[u8], cursor: &mut usize) -> Result<u32, WireError> {
    let s = read_slice(input, cursor, 4)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn read_uvarint(input: &[u8], cursor: &mut usize) -> Result<u64, WireError> {
    let mut acc: u64 = 0;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = read_u8(input, cursor)?;
        let part = u64::from(byte & 0x7F);
        if shift == 63 && part > 1 {
            return Err(WireError::InvalidField);
        }
        if (byte & 0x80) == 0 && shift > 0 && part == 0 {
            return Err(WireError::InvalidField);
        }
        acc |= part.checked_shl(shift).ok_or(WireError::InvalidField)?;
        if (byte & 0x80) == 0 {
            return Ok(acc);
        }
        shift += 7;
    }
    Err(WireError::InvalidField)
}

#[cfg(feature = "alloc")]
#[inline]
fn read_svarint(input: &[u8], cursor: &mut usize) -> Result<i64, WireError> {
    let zz = read_uvarint(input, cursor)?;
    Ok(((zz >> 1) as i64) ^ (-((zz & 1) as i64)))
}

#[cfg(feature = "alloc")]
fn read_string(
    input: &[u8],
    cursor: &mut usize,
    max_len: usize,
) -> Result<alloc::string::String, WireError> {
    let len = usize::try_from(read_uvarint(input, cursor)?).map_err(|_| WireError::InvalidField)?;
    if len > max_len {
        return Err(WireError::InvalidField);
    }
    let bytes = read_slice(input, cursor, len)?;
    let s = core::str::from_utf8(bytes).map_err(|_| WireError::InvalidUtf8)?;
    Ok(alloc::string::String::from(s))
}
