use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use thiserror::Error;

const WAL_MAGIC: &[u8; 8] = b"AEGEV01\0";
const WAL_TAG_BINDING: u8 = 1;
const WAL_TAG_AUDIT: u8 = 2;

#[derive(Debug, Error)]
pub enum EvidenceError {
    #[error("invalid evidence binding")]
    InvalidBinding,
    #[error("audit chain mismatch")]
    AuditChainMismatch,
    #[error("evidence not found")]
    NotFound,
    #[error("evidence store io failed: {0}")]
    Io(String),
    #[error("corrupt evidence wal: {0}")]
    CorruptWal(String),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum EvidenceLifecycleState {
    Created,
    Bound,
    Accessed,
    Archived,
    Deleted,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EvidenceBinding {
    pub evidence_ref_hash: [u8; 32],
    pub artifact_hash: [u8; 32],
    pub ast_signature_hash: [u8; 32],
    pub timestamp_ms: u64,
    pub binding_hash: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub sequence: u64,
    pub evidence_ref_hash: [u8; 32],
    pub operation: String,
    pub state: EvidenceLifecycleState,
    pub previous_hash: [u8; 32],
    pub record_hash: [u8; 32],
}

#[derive(Clone, Debug, Default)]
pub struct EvidenceStore {
    bindings: BTreeMap<[u8; 32], EvidenceBinding>,
    audit: Vec<AuditRecord>,
    wal_path: Option<PathBuf>,
}

impl EvidenceLifecycleState {
    fn to_byte(self) -> u8 {
        match self {
            Self::Created => 0,
            Self::Bound => 1,
            Self::Accessed => 2,
            Self::Archived => 3,
            Self::Deleted => 4,
        }
    }

    fn from_byte(byte: u8) -> Result<Self, EvidenceError> {
        match byte {
            0 => Ok(Self::Created),
            1 => Ok(Self::Bound),
            2 => Ok(Self::Accessed),
            3 => Ok(Self::Archived),
            4 => Ok(Self::Deleted),
            other => Err(EvidenceError::CorruptWal(format!(
                "invalid lifecycle state byte: {other}"
            ))),
        }
    }
}

impl EvidenceBinding {
    pub fn new(
        evidence_ref_hash: [u8; 32],
        artifact_hash: [u8; 32],
        ast_signature_hash: [u8; 32],
        timestamp_ms: u64,
    ) -> Result<Self, EvidenceError> {
        if !nonzero(&evidence_ref_hash) || !nonzero(&artifact_hash) || !nonzero(&ast_signature_hash)
        {
            return Err(EvidenceError::InvalidBinding);
        }
        let mut binding = Self {
            evidence_ref_hash,
            artifact_hash,
            ast_signature_hash,
            timestamp_ms,
            binding_hash: [0; 32],
        };
        binding.binding_hash = binding.compute_hash();
        Ok(binding)
    }

    pub fn compute_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"aegis-evidence-binding-v1");
        hasher.update(&self.evidence_ref_hash);
        hasher.update(&self.artifact_hash);
        hasher.update(&self.ast_signature_hash);
        hasher.update(&self.timestamp_ms.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    pub fn verify(&self) -> bool {
        nonzero(&self.binding_hash) && self.binding_hash == self.compute_hash()
    }
}

impl AuditRecord {
    pub fn new(
        sequence: u64,
        evidence_ref_hash: [u8; 32],
        operation: impl Into<String>,
        state: EvidenceLifecycleState,
        previous_hash: [u8; 32],
    ) -> Self {
        let mut record = Self {
            sequence,
            evidence_ref_hash,
            operation: operation.into(),
            state,
            previous_hash,
            record_hash: [0; 32],
        };
        record.record_hash = record.compute_hash();
        record
    }

    pub fn compute_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"aegis-evidence-audit-v1");
        hasher.update(&self.sequence.to_le_bytes());
        hasher.update(&self.evidence_ref_hash);
        hasher.update(self.operation.as_bytes());
        hasher.update(&[self.state as u8]);
        hasher.update(&self.previous_hash);
        *hasher.finalize().as_bytes()
    }
}

impl EvidenceStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn open_or_create(path: impl AsRef<Path>) -> Result<Self, EvidenceError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| EvidenceError::Io(err.to_string()))?;
        }
        if !path.exists() {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&path)
                .map_err(|err| EvidenceError::Io(err.to_string()))?;
            file.write_all(WAL_MAGIC)
                .and_then(|()| file.sync_all())
                .map_err(|err| EvidenceError::Io(err.to_string()))?;
            return Ok(Self {
                bindings: BTreeMap::new(),
                audit: Vec::new(),
                wal_path: Some(path),
            });
        }

        let mut loaded = Self::verify_wal_file(&path)?;
        loaded.wal_path = Some(path);
        Ok(loaded)
    }

    pub fn verify_wal_file(path: impl AsRef<Path>) -> Result<Self, EvidenceError> {
        let bytes = fs::read(path.as_ref()).map_err(|err| EvidenceError::Io(err.to_string()))?;
        if bytes.len() < WAL_MAGIC.len() || &bytes[..WAL_MAGIC.len()] != WAL_MAGIC {
            return Err(EvidenceError::CorruptWal("invalid wal header".to_string()));
        }
        let mut store = Self::new();
        let mut offset = WAL_MAGIC.len();
        while offset < bytes.len() {
            let (tag, payload, frame_len) = decode_wal_frame(&bytes[offset..])?;
            offset += frame_len;
            match tag {
                WAL_TAG_BINDING => {
                    let binding = decode_binding(payload)?;
                    if !binding.verify() {
                        return Err(EvidenceError::InvalidBinding);
                    }
                    if let Some(existing) = store.bindings.get(&binding.evidence_ref_hash)
                        && (existing.artifact_hash != binding.artifact_hash
                            || existing.ast_signature_hash != binding.ast_signature_hash)
                    {
                        return Err(EvidenceError::InvalidBinding);
                    }
                    store.bindings.insert(binding.evidence_ref_hash, binding);
                }
                WAL_TAG_AUDIT => {
                    let record = decode_audit_record(payload)?;
                    if record.record_hash != record.compute_hash() {
                        return Err(EvidenceError::AuditChainMismatch);
                    }
                    store.audit.push(record);
                }
                other => {
                    return Err(EvidenceError::CorruptWal(format!(
                        "unknown frame tag {other}"
                    )));
                }
            }
        }
        store.verify_audit_chain()?;
        Ok(store)
    }

    pub fn persist_to_wal(&self, path: impl AsRef<Path>) -> Result<(), EvidenceError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| EvidenceError::Io(err.to_string()))?;
        }
        let mut encoded = Vec::from(&WAL_MAGIC[..]);
        for binding in self.bindings.values() {
            append_wal_frame(&mut encoded, WAL_TAG_BINDING, &encode_binding(binding))?;
        }
        for record in &self.audit {
            append_wal_frame(&mut encoded, WAL_TAG_AUDIT, &encode_audit_record(record)?)?;
        }
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("evidence.wal");
        let tmp_name = format!(
            ".{file_name}.tmp.{}.{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let tmp_path = path.with_file_name(tmp_name);
        {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp_path)
                .map_err(|err| EvidenceError::Io(err.to_string()))?;
            if let Err(err) = file.write_all(&encoded).and_then(|()| file.sync_all()) {
                let _ = fs::remove_file(&tmp_path);
                return Err(EvidenceError::Io(err.to_string()));
            }
        }
        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(EvidenceError::Io(err.to_string()));
        }
        #[cfg(unix)]
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && let Ok(dir) = fs::File::open(parent)
        {
            let _ = dir.sync_all();
        }
        Ok(())
    }

    pub fn sealed_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"aegis-evidence-store-seal-v1");
        hasher.update(&(self.bindings.len() as u64).to_le_bytes());
        for binding in self.bindings.values() {
            hasher.update(&binding.binding_hash);
        }
        hasher.update(&(self.audit.len() as u64).to_le_bytes());
        for record in &self.audit {
            hasher.update(&record.record_hash);
        }
        *hasher.finalize().as_bytes()
    }

    pub fn bind(&mut self, binding: EvidenceBinding) -> Result<(), EvidenceError> {
        if !binding.verify() {
            return Err(EvidenceError::InvalidBinding);
        }
        let evidence_ref_hash = binding.evidence_ref_hash;
        if let Some(existing) = self.bindings.get(&evidence_ref_hash)
            && (existing.artifact_hash != binding.artifact_hash
                || existing.ast_signature_hash != binding.ast_signature_hash)
        {
            return Err(EvidenceError::InvalidBinding);
        }
        let next_audit =
            self.next_audit_record(evidence_ref_hash, "bind", EvidenceLifecycleState::Bound);
        if let Some(wal_path) = &self.wal_path {
            let mut batch = Vec::new();
            append_wal_frame(&mut batch, WAL_TAG_BINDING, &encode_binding(&binding))?;
            append_wal_frame(
                &mut batch,
                WAL_TAG_AUDIT,
                &encode_audit_record(&next_audit)?,
            )?;
            append_bytes_to_wal(wal_path, &batch)?;
        }
        self.bindings.insert(evidence_ref_hash, binding);
        self.audit.push(next_audit);
        Ok(())
    }

    pub fn get(&mut self, evidence_ref_hash: [u8; 32]) -> Result<EvidenceBinding, EvidenceError> {
        let binding = self
            .bindings
            .get(&evidence_ref_hash)
            .cloned()
            .ok_or(EvidenceError::NotFound)?;
        let next_audit = self.next_audit_record(
            evidence_ref_hash,
            "access",
            EvidenceLifecycleState::Accessed,
        );
        if let Some(wal_path) = &self.wal_path {
            let mut batch = Vec::new();
            append_wal_frame(
                &mut batch,
                WAL_TAG_AUDIT,
                &encode_audit_record(&next_audit)?,
            )?;
            append_bytes_to_wal(wal_path, &batch)?;
        }
        self.audit.push(next_audit);
        Ok(binding)
    }

    pub fn audit_trail(&self, evidence_ref_hash: [u8; 32]) -> Vec<&AuditRecord> {
        self.audit
            .iter()
            .filter(|record| record.evidence_ref_hash == evidence_ref_hash)
            .collect()
    }

    pub fn verify_audit_chain(&self) -> Result<(), EvidenceError> {
        let mut previous = [0; 32];
        for (index, record) in self.audit.iter().enumerate() {
            if record.sequence != index as u64 + 1
                || record.previous_hash != previous
                || record.record_hash != record.compute_hash()
            {
                return Err(EvidenceError::AuditChainMismatch);
            }
            previous = record.record_hash;
        }
        Ok(())
    }

    fn next_audit_record(
        &self,
        evidence_ref_hash: [u8; 32],
        operation: &str,
        state: EvidenceLifecycleState,
    ) -> AuditRecord {
        let previous_hash = self
            .audit
            .last()
            .map_or([0; 32], |record| record.record_hash);
        AuditRecord::new(
            self.audit.len() as u64 + 1,
            evidence_ref_hash,
            operation,
            state,
            previous_hash,
        )
    }
}

fn wal_frame_mac(tag: u8, payload: &[u8]) -> Result<[u8; 32], EvidenceError> {
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| EvidenceError::CorruptWal("wal frame payload exceeds u32::MAX".to_string()))?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"aegis-evidence-wal-frame-v1");
    hasher.update(&[tag]);
    hasher.update(&payload_len.to_le_bytes());
    hasher.update(payload);
    Ok(*hasher.finalize().as_bytes())
}

fn append_wal_frame(out: &mut Vec<u8>, tag: u8, payload: &[u8]) -> Result<(), EvidenceError> {
    let payload_len = u32::try_from(payload.len())
        .map_err(|_| EvidenceError::CorruptWal("wal frame payload exceeds u32::MAX".to_string()))?;
    let mac = wal_frame_mac(tag, payload)?;
    out.push(tag);
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&mac);
    Ok(())
}

fn append_bytes_to_wal(wal_path: &Path, batch: &[u8]) -> Result<(), EvidenceError> {
    let mut file = OpenOptions::new()
        .append(true)
        .open(wal_path)
        .map_err(|err| EvidenceError::Io(err.to_string()))?;
    file.write_all(batch)
        .and_then(|()| file.sync_all())
        .map_err(|err| EvidenceError::Io(err.to_string()))
}

fn decode_wal_frame(bytes: &[u8]) -> Result<(u8, &[u8], usize), EvidenceError> {
    if bytes.len() < 5 + 32 {
        return Err(EvidenceError::CorruptWal(
            "truncated frame header".to_string(),
        ));
    }
    let tag = bytes[0];
    let payload_len = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
    let payload_end = 5usize
        .checked_add(payload_len)
        .ok_or_else(|| EvidenceError::CorruptWal("frame length overflow".to_string()))?;
    let total_len = payload_end
        .checked_add(32)
        .ok_or_else(|| EvidenceError::CorruptWal("frame length overflow".to_string()))?;
    if total_len > bytes.len() {
        return Err(EvidenceError::CorruptWal(
            "truncated frame payload".to_string(),
        ));
    }
    let payload = &bytes[5..payload_end];
    let stored_mac = &bytes[payload_end..total_len];
    if wal_frame_mac(tag, payload)?.as_slice() != stored_mac {
        return Err(EvidenceError::CorruptWal("frame mac mismatch".to_string()));
    }
    Ok((tag, payload, total_len))
}

fn encode_binding(binding: &EvidenceBinding) -> [u8; 136] {
    let mut buf = [0u8; 136];
    buf[0..32].copy_from_slice(&binding.evidence_ref_hash);
    buf[32..64].copy_from_slice(&binding.artifact_hash);
    buf[64..96].copy_from_slice(&binding.ast_signature_hash);
    buf[96..104].copy_from_slice(&binding.timestamp_ms.to_le_bytes());
    buf[104..136].copy_from_slice(&binding.binding_hash);
    buf
}

fn decode_binding(payload: &[u8]) -> Result<EvidenceBinding, EvidenceError> {
    if payload.len() != 136 {
        return Err(EvidenceError::CorruptWal(
            "invalid binding payload length".to_string(),
        ));
    }
    let mut evidence_ref_hash = [0u8; 32];
    let mut artifact_hash = [0u8; 32];
    let mut ast_signature_hash = [0u8; 32];
    let mut binding_hash = [0u8; 32];
    evidence_ref_hash.copy_from_slice(&payload[0..32]);
    artifact_hash.copy_from_slice(&payload[32..64]);
    ast_signature_hash.copy_from_slice(&payload[64..96]);
    let timestamp_ms = u64::from_le_bytes(payload[96..104].try_into().unwrap_or([0u8; 8]));
    binding_hash.copy_from_slice(&payload[104..136]);
    Ok(EvidenceBinding {
        evidence_ref_hash,
        artifact_hash,
        ast_signature_hash,
        timestamp_ms,
        binding_hash,
    })
}

fn encode_audit_record(record: &AuditRecord) -> Result<Vec<u8>, EvidenceError> {
    let op_bytes = record.operation.as_bytes();
    let op_len = u32::try_from(op_bytes.len())
        .map_err(|_| EvidenceError::CorruptWal("operation too large".to_string()))?;
    let mut buf = Vec::with_capacity(8 + 32 + 1 + 32 + 32 + 4 + op_bytes.len());
    buf.extend_from_slice(&record.sequence.to_le_bytes());
    buf.extend_from_slice(&record.evidence_ref_hash);
    buf.push(record.state.to_byte());
    buf.extend_from_slice(&record.previous_hash);
    buf.extend_from_slice(&record.record_hash);
    buf.extend_from_slice(&op_len.to_le_bytes());
    buf.extend_from_slice(op_bytes);
    Ok(buf)
}

fn decode_audit_record(payload: &[u8]) -> Result<AuditRecord, EvidenceError> {
    const HEADER_LEN: usize = 8 + 32 + 1 + 32 + 32 + 4;
    if payload.len() < HEADER_LEN {
        return Err(EvidenceError::CorruptWal(
            "truncated audit payload".to_string(),
        ));
    }
    let sequence = u64::from_le_bytes(payload[0..8].try_into().unwrap_or([0u8; 8]));
    let mut evidence_ref_hash = [0u8; 32];
    evidence_ref_hash.copy_from_slice(&payload[8..40]);
    let state = EvidenceLifecycleState::from_byte(payload[40])?;
    let mut previous_hash = [0u8; 32];
    previous_hash.copy_from_slice(&payload[41..73]);
    let mut record_hash = [0u8; 32];
    record_hash.copy_from_slice(&payload[73..105]);
    let op_len =
        u32::from_le_bytes([payload[105], payload[106], payload[107], payload[108]]) as usize;
    if payload.len() != HEADER_LEN + op_len {
        return Err(EvidenceError::CorruptWal(
            "mismatched audit op length".to_string(),
        ));
    }
    let operation = std::str::from_utf8(&payload[HEADER_LEN..])
        .map_err(|_| EvidenceError::CorruptWal("invalid utf8 operation".to_string()))?
        .to_string();
    Ok(AuditRecord {
        sequence,
        evidence_ref_hash,
        operation,
        state,
        previous_hash,
        record_hash,
    })
}

fn nonzero(hash: &[u8; 32]) -> bool {
    hash.iter().any(|byte| *byte != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_wal_path(label: &str) -> PathBuf {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "aegis_evidence_wal_{}_{}_{}.wal",
            label,
            std::process::id(),
            id
        ))
    }

    fn hash(label: &str) -> [u8; 32] {
        *blake3::hash(label.as_bytes()).as_bytes()
    }

    #[test]
    fn evidence_binding_and_audit_are_tamper_evident() {
        let binding = EvidenceBinding::new(hash("ref"), hash("artifact"), hash("ast"), 42).unwrap();
        assert!(binding.verify());
        let mut store = EvidenceStore::new();
        store.bind(binding.clone()).unwrap();
        assert_eq!(store.get(binding.evidence_ref_hash).unwrap(), binding);
        assert_eq!(store.audit_trail(binding.evidence_ref_hash).len(), 2);
        assert!(store.verify_audit_chain().is_ok());
        store.audit[0].operation = "tampered".to_string();
        assert!(store.verify_audit_chain().is_err());
    }

    #[test]
    fn evidence_store_persists_wal_and_reloads_across_restarts() {
        let wal_path = temp_wal_path("reload");
        let _ = fs::remove_file(&wal_path);
        let binding =
            EvidenceBinding::new(hash("ref-wal"), hash("art-wal"), hash("ast-wal"), 99).unwrap();
        let original_seal = {
            let mut store = EvidenceStore::open_or_create(&wal_path).unwrap();
            store.bind(binding.clone()).unwrap();
            let loaded = store.get(binding.evidence_ref_hash).unwrap();
            assert_eq!(loaded, binding);
            store.sealed_digest()
        };

        let reopened = EvidenceStore::open_or_create(&wal_path).unwrap();
        assert_eq!(reopened.sealed_digest(), original_seal);
        assert_eq!(reopened.audit_trail(binding.evidence_ref_hash).len(), 2);
        let _ = fs::remove_file(&wal_path);
    }

    #[test]
    fn tampered_or_truncated_wal_fails_closed() {
        let wal_path = temp_wal_path("tamper");
        let _ = fs::remove_file(&wal_path);
        {
            let mut store = EvidenceStore::open_or_create(&wal_path).unwrap();
            let binding =
                EvidenceBinding::new(hash("ref-tamper"), hash("art-t"), hash("ast-t"), 7).unwrap();
            store.bind(binding).unwrap();
        }
        let original = fs::read(&wal_path).unwrap();
        let mut flipped = original.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0xFF;
        fs::write(&wal_path, &flipped).unwrap();
        assert!(matches!(
            EvidenceStore::verify_wal_file(&wal_path),
            Err(EvidenceError::CorruptWal(_))
        ));

        fs::write(&wal_path, &original[..original.len() - 5]).unwrap();
        assert!(matches!(
            EvidenceStore::verify_wal_file(&wal_path),
            Err(EvidenceError::CorruptWal(_))
        ));
        let _ = fs::remove_file(&wal_path);
    }

    #[test]
    fn bind_rejects_conflicting_overwrite_and_persist_to_wal_is_atomic() {
        let wal_path = temp_wal_path("atomic_conflict");
        let _ = fs::remove_file(&wal_path);
        let ref_h = hash("ref-1");
        let b1 = EvidenceBinding::new(ref_h, hash("art-1"), hash("ast-1"), 10).unwrap();
        let b2_conflict = EvidenceBinding::new(ref_h, hash("art-2"), hash("ast-1"), 11).unwrap();

        let mut store = EvidenceStore::open_or_create(&wal_path).unwrap();
        store.bind(b1.clone()).unwrap();
        assert!(matches!(
            store.bind(b2_conflict),
            Err(EvidenceError::InvalidBinding)
        ));
        assert_eq!(store.get(ref_h).unwrap(), b1);

        // Persisting WAL must overwrite atomically without leaving temp files behind.
        store.persist_to_wal(&wal_path).unwrap();
        let reloaded = EvidenceStore::verify_wal_file(&wal_path).unwrap();
        assert_eq!(reloaded.sealed_digest(), store.sealed_digest());
        let _ = fs::remove_file(&wal_path);
    }
}
