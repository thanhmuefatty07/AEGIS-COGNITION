//! RFC 9171 Bundle Protocol v7 (`ciborium` CBOR) store-and-forward DTN queue
//! integrated with partition fail-closed safety (`ClusterPartitionState`).
//!
//! Uses compact `ipn:<node>.<svc>` EIDs (`[2, [node, svc]]`) to avoid `dtn://` URI bloat,
//! batches `TeamBoardDelta` logs and `@art:`/`@patch:` artifacts, persists pending bundles in
//! SQLite WAL across restarts, and pauses `ExternalWrite` / `Destructive` / `FinancialLegal`
//! side effects when `WriterPartitioned`.

use crate::error::TransportError;
use ciborium::Value;
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;
use std::sync::Mutex;

/// Mirrors `core/rust/src/distributed.rs` `ClusterPartitionState`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClusterPartitionState {
    WriterReachable,
    WriterPartitioned,
}

/// Mirrors `core/rust/src/policy.rs` `SideEffectClass`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SideEffectClass {
    None,
    LocalReversible,
    ExternalRead,
    ExternalWrite,
    Destructive,
    FinancialLegal,
}

impl SideEffectClass {
    #[inline]
    pub const fn pauses_on_partition(self) -> bool {
        matches!(
            self,
            Self::ExternalWrite | Self::Destructive | Self::FinancialLegal
        )
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::LocalReversible => "LOCAL_REVERSIBLE",
            Self::ExternalRead => "EXTERNAL_READ",
            Self::ExternalWrite => "EXTERNAL_WRITE",
            Self::Destructive => "DESTRUCTIVE",
            Self::FinancialLegal => "FINANCIAL_LEGAL",
        }
    }

    pub fn parse_str(value: &str) -> Result<Self, TransportError> {
        match value {
            "NONE" => Ok(Self::None),
            "LOCAL_REVERSIBLE" => Ok(Self::LocalReversible),
            "EXTERNAL_READ" => Ok(Self::ExternalRead),
            "EXTERNAL_WRITE" => Ok(Self::ExternalWrite),
            "DESTRUCTIVE" => Ok(Self::Destructive),
            "FINANCIAL_LEGAL" => Ok(Self::FinancialLegal),
            _ => Err(TransportError::InvalidFrame(format!(
                "unknown DTN side_effect_class: {value}"
            ))),
        }
    }
}

/// Compact RFC 9171 `ipn:<node>.<service>` Endpoint ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct IpnEid {
    pub node: u64,
    pub service: u64,
}

impl IpnEid {
    pub fn to_cbor_value(self) -> Value {
        Value::Array(vec![
            Value::Integer(2.into()),
            Value::Array(vec![
                Value::Integer(self.node.into()),
                Value::Integer(self.service.into()),
            ]),
        ])
    }

    pub fn from_cbor_value(val: &Value) -> Result<Self, TransportError> {
        let arr = val
            .as_array()
            .ok_or_else(|| TransportError::Cbor("BPv7 EID must be CBOR array".to_string()))?;
        if arr.len() != 2 {
            return Err(TransportError::Cbor(
                "BPv7 EID must have 2 elements".to_string(),
            ));
        }
        let scheme = arr[0]
            .as_integer()
            .and_then(|i| i64::try_from(i).ok())
            .ok_or_else(|| TransportError::Cbor("BPv7 EID scheme must be integer".to_string()))?;
        if scheme != 2 {
            return Err(TransportError::Cbor(
                "only compact ipn (scheme=2) EIDs supported".to_string(),
            ));
        }
        let ssp = arr[1].as_array().ok_or_else(|| {
            TransportError::Cbor("ipn EID ssp must be 2-element array".to_string())
        })?;
        if ssp.len() != 2 {
            return Err(TransportError::Cbor("ipn ssp length != 2".to_string()));
        }
        let node = ssp[0]
            .as_integer()
            .and_then(|i| u64::try_from(i).ok())
            .ok_or_else(|| TransportError::Cbor("invalid ipn node id".to_string()))?;
        let service = ssp[1]
            .as_integer()
            .and_then(|i| u64::try_from(i).ok())
            .ok_or_else(|| TransportError::Cbor("invalid ipn service id".to_string()))?;
        Ok(Self { node, service })
    }
}

/// RFC 9171 BPv7 Bundle (Primary Block + Canonical Payload Block encoded as CBOR indefinite/definite array).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Bpv7Bundle {
    pub bundle_flags: u64,
    pub destination: IpnEid,
    pub source: IpnEid,
    pub report_to: IpnEid,
    pub creation_ms: u64,
    pub sequence_num: u64,
    pub lifetime_ms: u64,
    pub payload: Vec<u8>,
}

impl Bpv7Bundle {
    /// Unique bundle identifier (`src.node:src.service:creation_ms:seq`).
    pub fn bundle_id(&self) -> String {
        format!(
            "ipn:{}.{}:{}:{}",
            self.source.node, self.source.service, self.creation_ms, self.sequence_num
        )
    }

    /// Encodes an RFC 9171 CBOR bundle with CRC-32C (`crc_type = 2`) integrity fields.
    pub fn encode_cbor(&self) -> Result<Vec<u8>, TransportError> {
        let mut primary_unsigned = Value::Array(vec![
            Value::Integer(7.into()),
            Value::Integer(self.bundle_flags.into()),
            Value::Integer(2.into()), // CRC-32C
            self.destination.to_cbor_value(),
            self.source.to_cbor_value(),
            self.report_to.to_cbor_value(),
            Value::Array(vec![
                Value::Integer(self.creation_ms.into()),
                Value::Integer(self.sequence_num.into()),
            ]),
            Value::Integer(self.lifetime_ms.into()),
            Value::Bytes(vec![0u8; 4]),
        ]);
        let mut tmp_p = Vec::new();
        ciborium::into_writer(&primary_unsigned, &mut tmp_p)
            .map_err(|e| TransportError::Cbor(e.to_string()))?;
        let p_crc = crc32c_castagnoli(&tmp_p);
        if let Value::Array(ref mut items) = primary_unsigned {
            items[8] = Value::Bytes(p_crc.to_be_bytes().to_vec());
        }

        let mut payload_block = Value::Array(vec![
            Value::Integer(1.into()), // Canonical Payload Block type
            Value::Integer(1.into()), // Block number 1
            Value::Integer(0.into()),
            Value::Integer(2.into()), // CRC-32C
            Value::Bytes(self.payload.clone()),
            Value::Bytes(vec![0u8; 4]),
        ]);
        let mut tmp_b = Vec::new();
        ciborium::into_writer(&payload_block, &mut tmp_b)
            .map_err(|e| TransportError::Cbor(e.to_string()))?;
        let b_crc = crc32c_castagnoli(&tmp_b);
        if let Value::Array(ref mut items) = payload_block {
            items[5] = Value::Bytes(b_crc.to_be_bytes().to_vec());
        }

        let bundle = Value::Array(vec![primary_unsigned, payload_block]);
        let mut out = Vec::new();
        ciborium::into_writer(&bundle, &mut out)
            .map_err(|e| TransportError::Cbor(e.to_string()))?;
        Ok(out)
    }

    /// Decodes and verifies RFC 9171 BPv7 CBOR bundle & CRC-32C checksums.
    pub fn decode_cbor(raw: &[u8]) -> Result<Self, TransportError> {
        let top: Value =
            ciborium::from_reader(raw).map_err(|e| TransportError::Cbor(e.to_string()))?;
        let blocks = top
            .as_array()
            .ok_or_else(|| TransportError::Cbor("BPv7 bundle must be CBOR array".to_string()))?;
        if blocks.len() != 2 {
            return Err(TransportError::Cbor(
                "BPv7 bundle must contain exactly primary and payload blocks".to_string(),
            ));
        }

        let primary = blocks[0]
            .as_array()
            .ok_or_else(|| TransportError::Cbor("BPv7 primary block must be array".to_string()))?;
        if primary.len() != 9 {
            return Err(TransportError::Cbor(
                "BPv7 primary block length mismatch".to_string(),
            ));
        }
        let version = primary[0]
            .as_integer()
            .and_then(|i| u64::try_from(i).ok())
            .ok_or_else(|| TransportError::Cbor("invalid BPv7 version".to_string()))?;
        if version != 7 {
            return Err(TransportError::Cbor(format!(
                "unsupported BPv7 version {version}"
            )));
        }
        let bundle_flags = primary[1]
            .as_integer()
            .and_then(|i| u64::try_from(i).ok())
            .ok_or_else(|| TransportError::Cbor("invalid BPv7 flags".to_string()))?;
        let crc_type = primary[2]
            .as_integer()
            .and_then(|i| u64::try_from(i).ok())
            .ok_or_else(|| TransportError::Cbor("invalid BPv7 crc_type".to_string()))?;
        if crc_type != 2 {
            return Err(TransportError::Cbor(format!(
                "unsupported BPv7 primary crc_type {crc_type}: CRC-32C required"
            )));
        }
        let expected_crc = primary[8]
            .as_bytes()
            .ok_or_else(|| TransportError::Cbor("missing primary CRC bytes".to_string()))?;
        let mut zeroed = primary.clone();
        zeroed[8] = Value::Bytes(vec![0u8; 4]);
        let mut tmp = Vec::new();
        ciborium::into_writer(&Value::Array(zeroed), &mut tmp)
            .map_err(|e| TransportError::Cbor(e.to_string()))?;
        if crc32c_castagnoli(&tmp).to_be_bytes().as_slice() != expected_crc.as_slice() {
            return Err(TransportError::Cbor(
                "BPv7 primary block CRC-32C mismatch".to_string(),
            ));
        }
        let destination = IpnEid::from_cbor_value(&primary[3])?;
        let source = IpnEid::from_cbor_value(&primary[4])?;
        let report_to = IpnEid::from_cbor_value(&primary[5])?;
        let ts_arr = primary[6]
            .as_array()
            .ok_or_else(|| TransportError::Cbor("invalid BPv7 creation timestamp".to_string()))?;
        if ts_arr.len() != 2 {
            return Err(TransportError::Cbor(
                "invalid BPv7 creation timestamp len".to_string(),
            ));
        }
        let creation_ms = ts_arr[0]
            .as_integer()
            .and_then(|i| u64::try_from(i).ok())
            .ok_or_else(|| TransportError::Cbor("invalid creation_ms".to_string()))?;
        let sequence_num = ts_arr[1]
            .as_integer()
            .and_then(|i| u64::try_from(i).ok())
            .ok_or_else(|| TransportError::Cbor("invalid sequence_num".to_string()))?;
        let lifetime_ms = primary[7]
            .as_integer()
            .and_then(|i| u64::try_from(i).ok())
            .ok_or_else(|| TransportError::Cbor("invalid lifetime_ms".to_string()))?;

        let payload_blk = blocks[1]
            .as_array()
            .ok_or_else(|| TransportError::Cbor("BPv7 payload block must be array".to_string()))?;
        if payload_blk.len() != 6 {
            return Err(TransportError::Cbor(
                "BPv7 payload block length mismatch".to_string(),
            ));
        }
        let blk_type = payload_blk[0]
            .as_integer()
            .and_then(|i| u64::try_from(i).ok())
            .ok_or_else(|| TransportError::Cbor("invalid payload block type".to_string()))?;
        if blk_type != 1 {
            return Err(TransportError::Cbor(format!(
                "unsupported BPv7 payload block type {blk_type}: expected 1"
            )));
        }
        let blk_crc_type = payload_blk[3]
            .as_integer()
            .and_then(|i| u64::try_from(i).ok())
            .ok_or_else(|| TransportError::Cbor("invalid payload crc_type".to_string()))?;
        if blk_crc_type != 2 {
            return Err(TransportError::Cbor(format!(
                "unsupported BPv7 payload crc_type {blk_crc_type}: CRC-32C required"
            )));
        }
        let expected_crc = payload_blk[5]
            .as_bytes()
            .ok_or_else(|| TransportError::Cbor("missing payload CRC bytes".to_string()))?;
        let mut zeroed = payload_blk.clone();
        zeroed[5] = Value::Bytes(vec![0u8; 4]);
        let mut tmp = Vec::new();
        ciborium::into_writer(&Value::Array(zeroed), &mut tmp)
            .map_err(|e| TransportError::Cbor(e.to_string()))?;
        if crc32c_castagnoli(&tmp).to_be_bytes().as_slice() != expected_crc.as_slice() {
            return Err(TransportError::Cbor(
                "BPv7 payload block CRC-32C mismatch".to_string(),
            ));
        }
        let payload = payload_blk[4]
            .as_bytes()
            .ok_or_else(|| {
                TransportError::Cbor("BPv7 payload data must be CBOR byte string".to_string())
            })?
            .clone();

        Ok(Self {
            bundle_flags,
            destination,
            source,
            report_to,
            creation_ms,
            sequence_num,
            lifetime_ms,
            payload,
        })
    }
}

fn crc32c_castagnoli(data: &[u8]) -> u32 {
    const POLY: u32 = 0x82F6_3B78;
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
        }
    }
    !crc
}

/// Persistent SQLite WAL BPv7 store-and-forward DTN queue with partition fail-closed gating.
pub struct DtnBundleStore {
    conn: Mutex<Connection>,
}

impl DtnBundleStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, TransportError> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS dtn_bpv7_bundles (
                 bundle_id TEXT PRIMARY KEY NOT NULL,
                 side_effect_class TEXT NOT NULL,
                 cbor_bytes BLOB NOT NULL,
                 expires_at_ms INTEGER NOT NULL,
                 enqueued_at_ms INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS dtn_bpv7_fifo_idx
                 ON dtn_bpv7_bundles(enqueued_at_ms, bundle_id);",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn open_in_memory() -> Result<Self, TransportError> {
        Self::open(":memory:")
    }

    /// Enqueues a BPv7 bundle, failing closed if `partition_state == WriterPartitioned` and
    /// `side_effect.pauses_on_partition()`. Idempotent on duplicate `bundle_id`.
    pub fn enqueue(
        &self,
        bundle: &Bpv7Bundle,
        side_effect: SideEffectClass,
        partition_state: ClusterPartitionState,
        now_ms: u64,
    ) -> Result<bool, TransportError> {
        if partition_state == ClusterPartitionState::WriterPartitioned
            && side_effect.pauses_on_partition()
        {
            return Err(TransportError::PartitionPausesSideEffects);
        }
        let bundle_id = bundle.bundle_id();
        let expires_at_ms = bundle.creation_ms.saturating_add(bundle.lifetime_ms);
        if expires_at_ms <= now_ms {
            return Ok(false);
        }
        let cbor = bundle.encode_cbor()?;
        let guard = self
            .conn
            .lock()
            .map_err(|_| TransportError::Unavailable("DTN mutex poisoned".to_string()))?;
        let existing: Option<String> = guard
            .query_row(
                "SELECT bundle_id FROM dtn_bpv7_bundles WHERE bundle_id = ?1",
                params![bundle_id],
                |row| row.get(0),
            )
            .optional()?;
        if existing.is_some() {
            return Ok(false);
        }
        guard.execute(
            "INSERT INTO dtn_bpv7_bundles (bundle_id, side_effect_class, cbor_bytes, expires_at_ms, enqueued_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                bundle_id,
                side_effect.as_str(),
                cbor,
                i64::try_from(expires_at_ms).unwrap_or(i64::MAX),
                i64::try_from(now_ms).unwrap_or(i64::MAX),
            ],
        )?;
        Ok(true)
    }

    /// Pops the oldest non-expired bundle along with its persisted `SideEffectClass`.
    pub fn pop_next_with_class(
        &self,
        now_ms: u64,
    ) -> Result<Option<(Bpv7Bundle, SideEffectClass)>, TransportError> {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| TransportError::Unavailable("DTN mutex poisoned".to_string()))?;
        let tx = guard.transaction()?;
        tx.execute(
            "DELETE FROM dtn_bpv7_bundles WHERE expires_at_ms <= ?1",
            params![i64::try_from(now_ms).unwrap_or(i64::MAX)],
        )?;
        let row: Option<(String, String, Vec<u8>)> = tx
            .query_row(
                "SELECT bundle_id, side_effect_class, cbor_bytes FROM dtn_bpv7_bundles
                 ORDER BY enqueued_at_ms ASC, bundle_id ASC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((bundle_id, side_effect_raw, cbor)) = row else {
            tx.commit()?;
            return Ok(None);
        };
        let side_effect = SideEffectClass::parse_str(&side_effect_raw)?;
        let bundle = Bpv7Bundle::decode_cbor(&cbor)?;
        tx.execute(
            "DELETE FROM dtn_bpv7_bundles WHERE bundle_id = ?1",
            params![bundle_id],
        )?;
        tx.commit()?;
        Ok(Some((bundle, side_effect)))
    }

    /// Pops the oldest non-expired bundle (and purges expired entries).
    pub fn pop_next(&self, now_ms: u64) -> Result<Option<Bpv7Bundle>, TransportError> {
        Ok(self.pop_next_with_class(now_ms)?.map(|(bundle, _)| bundle))
    }

    pub fn pending_count(&self, now_ms: u64) -> Result<usize, TransportError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| TransportError::Unavailable("DTN mutex poisoned".to_string()))?;
        let cnt: i64 = guard.query_row(
            "SELECT COUNT(*) FROM dtn_bpv7_bundles WHERE expires_at_ms > ?1",
            params![i64::try_from(now_ms).unwrap_or(i64::MAX)],
            |r| r.get(0),
        )?;
        Ok(usize::try_from(cnt).unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pop_next_with_class_does_not_delete_row_when_cbor_decode_fails() {
        let store = DtnBundleStore::open_in_memory().unwrap();
        {
            let guard = store.conn.lock().unwrap();
            guard
                .execute(
                    "INSERT INTO dtn_bpv7_bundles (bundle_id, side_effect_class, cbor_bytes, expires_at_ms, enqueued_at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params!["bad-cbor-id", "LOCAL_REVERSIBLE", vec![0xFFu8, 0x00, 0x01], 2_000_000i64, 1_000i64],
                )
                .unwrap();
        }
        assert!(matches!(
            store.pop_next_with_class(1_500),
            Err(TransportError::Cbor(_))
        ));
        assert_eq!(store.pending_count(1_500).unwrap(), 1);
    }
}
