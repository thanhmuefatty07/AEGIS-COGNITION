use blake3::Hasher;
use parking_lot::Mutex;
use std::collections::{HashSet, VecDeque};
use std::env;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

pub type ArtifactHash = [u8; 32];

const DEFAULT_MAX_ARENA_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_MAX_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_SEAL_BATCH_BYTES: usize = 4 * 1024 * 1024;
/// Depth of the shadow-sealer bounded mpsc channel.
///
/// Tuned for production backpressure ceilings:
/// - 1024 produced a hard throughput ceiling around 8K-10K ops/sec under
///   sustained load where senders blocked before receiving `Ok`.
/// - 4096 (BUG-002 fix) covers ~40K ops/sec at p99, with backpressure only
///   emerging at spikes above that sustained rate.
/// - Upper bound kept at a power of two so callers can use it as the
///   `mpsc::channel` channel-capacity argument with predictable wait-queue
///   memory usage (~ `queue_depth * sizeof(ShadowSealCommand)`).
///
/// Override at runtime via `start_with_queue_depth` from config; this
/// constant is only the default.
const SHADOW_SEALER_QUEUE_DEPTH: usize = 4096;
const SHADOW_WAL_MAGIC: &[u8; 8] = b"AEGWAL01";
const SHADOW_WAL_HEADER_BYTES: usize = 8 + 4 + 4 + 8 + 32 + 32; // 88 bytes
const SHADOW_WAL_MAC_BYTES: usize = 32;
const SHADOW_WAL_DEFAULT_SEGMENT_BYTES: u64 = 64 * 1024 * 1024;
const SHADOW_WAL_MAX_RETAINED_SEGMENTS: usize = 4;
const SHADOW_WAL_GROUP_MIN_BATCH: usize = 64;
const SHADOW_WAL_GROUP_MAX_BATCH: usize = 256;
const SHADOW_WAL_GROUP_MAX_WAIT: Duration = Duration::from_millis(2);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrustLevel {
    Dev,
    Staging,
    Prod,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArenaAdmission {
    Accepted,
    DegradedWarning,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HotEngineError {
    InvalidInput,
    OversizedArtifact,
    ArenaFull,
    InvalidHandle,
    GenerationMismatch,
    SealerClosed,
    SealerBackpressure,
    SealFailed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvidenceHandle {
    pub slot: u32,
    pub generation: u32,
    pub byte_len: u64,
    pub artifact_hash: ArtifactHash,
    pub storage_ref_hash: ArtifactHash,
    pub trust_level: TrustLevel,
    pub admission: ArenaAdmission,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArenaStats {
    pub live_bytes: usize,
    pub live_slots: usize,
    pub free_slots: usize,
    pub total_commits: u64,
    pub total_degraded_commits: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShadowSealReceipt {
    pub slot: u32,
    pub generation: u32,
    pub byte_len: u64,
    pub artifact_hash: ArtifactHash,
    pub file_path: PathBuf,
    pub seal_hash: ArtifactHash,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShadowSealBatchReceipt {
    pub receipt_count: usize,
    pub total_bytes: u64,
    pub batch_hash: ArtifactHash,
    pub receipts: Vec<ShadowSealReceipt>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShadowSealBackpressureRecord {
    pub slot: u32,
    pub generation: u32,
    pub byte_len: u64,
    pub artifact_hash: ArtifactHash,
    pub storage_ref_hash: ArtifactHash,
    pub queue_depth: usize,
    pub backpressure_sequence: u64,
    pub backpressure_hash: ArtifactHash,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShadowSealerStats {
    pub queue_depth: usize,
    pub queued_admissions: u64,
    pub backpressure_rejections: u64,
}

pub enum ShadowSealAdmission {
    Queued(oneshot::Receiver<Result<ShadowSealReceipt, HotEngineError>>),
    Backpressured(ShadowSealBackpressureRecord),
}

#[derive(Clone, Debug)]
pub struct InMemoryEvidenceArena {
    inner: Arc<Mutex<ArenaInner>>,
    max_live_bytes: usize,
    max_artifact_bytes: usize,
    trust_level: TrustLevel,
    total_commits: Arc<AtomicU64>,
    total_degraded_commits: Arc<AtomicU64>,
}

#[derive(Clone, Debug)]
struct ArenaInner {
    slots: Vec<ArenaSlot>,
    free: Vec<u32>,
    live_bytes: usize,
}

#[derive(Clone, Debug)]
struct ArenaSlot {
    generation: u32,
    payload: Option<Arc<Vec<u8>>>,
    artifact_hash: ArtifactHash,
    storage_ref_hash: ArtifactHash,
}

#[derive(Clone, Debug)]
struct ShadowSealRequest {
    handle: EvidenceHandle,
    payload: Arc<Vec<u8>>,
}

pub struct AsyncShadowSealer {
    sender: mpsc::Sender<ShadowSealCommand>,
    queue_depth: usize,
    queued_admissions: Arc<AtomicU64>,
    backpressure_rejections: Arc<AtomicU64>,
    join: Option<JoinHandle<()>>,
    #[cfg(test)]
    paused_receiver: Option<mpsc::Receiver<ShadowSealCommand>>,
}

enum ShadowSealCommand {
    Seal(
        ShadowSealRequest,
        oneshot::Sender<Result<ShadowSealReceipt, HotEngineError>>,
    ),
    Flush(oneshot::Sender<Result<ShadowSealBatchReceipt, HotEngineError>>),
    Shutdown,
}

impl TrustLevel {
    pub fn from_env() -> Self {
        match env::var("AEGIS_TRUST_LEVEL")
            .unwrap_or_else(|_| "PROD".to_string())
            .trim()
            .to_ascii_uppercase()
            .as_str()
        {
            "DEV" => Self::Dev,
            "STAGING" => Self::Staging,
            _ => Self::Prod,
        }
    }

    pub fn physical_witness_required(self) -> bool {
        matches!(self, Self::Prod)
    }

    pub fn fail_closed(self) -> bool {
        matches!(self, Self::Prod)
    }
}

impl InMemoryEvidenceArena {
    pub fn new(trust_level: TrustLevel, max_live_bytes: usize, max_artifact_bytes: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(ArenaInner {
                slots: Vec::new(),
                free: Vec::new(),
                live_bytes: 0,
            })),
            max_live_bytes: max_live_bytes.max(1),
            max_artifact_bytes: max_artifact_bytes.max(1),
            trust_level,
            total_commits: Arc::new(AtomicU64::new(0)),
            total_degraded_commits: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn from_env() -> Self {
        Self::new(
            TrustLevel::from_env(),
            DEFAULT_MAX_ARENA_BYTES,
            DEFAULT_MAX_ARTIFACT_BYTES,
        )
    }

    pub fn commit(&self, payload: impl AsRef<[u8]>) -> Result<EvidenceHandle, HotEngineError> {
        let bytes = payload.as_ref();
        if bytes.is_empty() {
            return Err(HotEngineError::InvalidInput);
        }
        if bytes.len() > self.max_artifact_bytes {
            return Err(HotEngineError::OversizedArtifact);
        }

        self.commit_owned(bytes.to_vec())
    }

    /// Commit an owned payload without copying it into a second payload allocation.
    ///
    /// This is the ownership-preserving path for FFI adapters that already
    /// received a `Vec<u8>`.  The compatibility `commit` method above still
    /// accepts borrowed buffers and therefore retains its copy semantics.
    pub fn commit_owned(&self, payload: Vec<u8>) -> Result<EvidenceHandle, HotEngineError> {
        if payload.is_empty() {
            return Err(HotEngineError::InvalidInput);
        }
        if payload.len() > self.max_artifact_bytes {
            return Err(HotEngineError::OversizedArtifact);
        }

        let artifact_hash = simd_blake3_hash(&payload);
        self.commit_arc(Arc::new(payload), artifact_hash)
    }

    fn commit_arc(
        &self,
        payload: Arc<Vec<u8>>,
        artifact_hash: ArtifactHash,
    ) -> Result<EvidenceHandle, HotEngineError> {
        let admission = if self.trust_level == TrustLevel::Dev {
            self.total_degraded_commits.fetch_add(1, Ordering::Relaxed);
            ArenaAdmission::DegradedWarning
        } else {
            ArenaAdmission::Accepted
        };
        let mut inner = self.inner.lock();
        let next_live_bytes = inner
            .live_bytes
            .checked_add(payload.len())
            .ok_or(HotEngineError::ArenaFull)?;
        if next_live_bytes > self.max_live_bytes {
            return Err(HotEngineError::ArenaFull);
        }

        let slot_index = if let Some(slot) = inner.free.pop() {
            slot
        } else {
            let slot = inner.slots.len();
            if slot > u32::MAX as usize {
                return Err(HotEngineError::ArenaFull);
            }
            inner.slots.push(ArenaSlot {
                generation: 0,
                payload: None,
                artifact_hash: [0; 32],
                storage_ref_hash: [0; 32],
            });
            slot as u32
        };
        let generation = inner.slots[slot_index as usize]
            .generation
            .wrapping_add(1)
            .max(1);
        let storage_ref_hash = arena_storage_ref_hash(slot_index, generation, artifact_hash);
        let byte_len = payload.len() as u64;
        inner.slots[slot_index as usize] = ArenaSlot {
            generation,
            payload: Some(payload),
            artifact_hash,
            storage_ref_hash,
        };
        inner.live_bytes = next_live_bytes;
        self.total_commits.fetch_add(1, Ordering::Relaxed);

        Ok(EvidenceHandle {
            slot: slot_index,
            generation,
            byte_len,
            artifact_hash,
            storage_ref_hash,
            trust_level: self.trust_level,
            admission,
        })
    }

    /// Return the arena-owned payload while preserving its allocation.
    ///
    /// The arena intentionally stores `Arc<Vec<u8>>` rather than converting an
    /// owned `Vec<u8>` to `Arc<[u8]>`: the standard-library conversion allocates
    /// an Arc slice, whereas `Arc::new(payload)` can retain the Vec buffer.
    pub fn payload_arc(&self, handle: &EvidenceHandle) -> Result<Arc<Vec<u8>>, HotEngineError> {
        let inner = self.inner.lock();
        let slot = inner
            .slots
            .get(handle.slot as usize)
            .ok_or(HotEngineError::InvalidHandle)?;
        if slot.generation != handle.generation
            || slot.artifact_hash != handle.artifact_hash
            || slot.storage_ref_hash != handle.storage_ref_hash
        {
            return Err(HotEngineError::GenerationMismatch);
        }
        slot.payload
            .as_ref()
            .cloned()
            .ok_or(HotEngineError::InvalidHandle)
    }

    pub fn release(&self, handle: &EvidenceHandle) -> Result<(), HotEngineError> {
        let mut inner = self.inner.lock();
        let slot = inner
            .slots
            .get_mut(handle.slot as usize)
            .ok_or(HotEngineError::InvalidHandle)?;
        if slot.generation != handle.generation
            || slot.artifact_hash != handle.artifact_hash
            || slot.storage_ref_hash != handle.storage_ref_hash
        {
            return Err(HotEngineError::GenerationMismatch);
        }
        let byte_len = slot
            .payload
            .as_ref()
            .map(|payload| payload.len())
            .ok_or(HotEngineError::InvalidHandle)?;
        slot.payload = None;
        inner.live_bytes = inner.live_bytes.saturating_sub(byte_len);
        inner.free.push(handle.slot);
        Ok(())
    }

    pub fn stats(&self) -> ArenaStats {
        let inner = self.inner.lock();
        ArenaStats {
            live_bytes: inner.live_bytes,
            live_slots: inner
                .slots
                .iter()
                .filter(|slot| slot.payload.is_some())
                .count(),
            free_slots: inner.free.len(),
            total_commits: self.total_commits.load(Ordering::Relaxed),
            total_degraded_commits: self.total_degraded_commits.load(Ordering::Relaxed),
        }
    }

    pub fn trust_level(&self) -> TrustLevel {
        self.trust_level
    }
}

impl EvidenceHandle {
    pub fn is_valid(&self) -> bool {
        self.slot != u32::MAX
            && self.generation > 0
            && self.byte_len > 0
            && nonzero_hash(&self.artifact_hash)
            && nonzero_hash(&self.storage_ref_hash)
            && self.storage_ref_hash
                == arena_storage_ref_hash(self.slot, self.generation, self.artifact_hash)
    }
}

impl ShadowSealReceipt {
    pub fn is_valid(&self) -> bool {
        self.generation > 0
            && self.byte_len > 0
            && nonzero_hash(&self.artifact_hash)
            && nonzero_hash(&self.seal_hash)
            && !self.file_path.as_os_str().is_empty()
            && self.seal_hash
                == shadow_seal_receipt_hash(
                    self.slot,
                    self.generation,
                    self.byte_len,
                    self.artifact_hash,
                    &self.file_path,
                )
    }
}

impl ShadowSealBatchReceipt {
    pub fn is_valid(&self) -> bool {
        self.receipt_count > 0
            && self.receipt_count == self.receipts.len()
            && self.total_bytes
                == self
                    .receipts
                    .iter()
                    .map(|receipt| receipt.byte_len)
                    .sum::<u64>()
            && nonzero_hash(&self.batch_hash)
            && self.batch_hash == shadow_seal_batch_hash(&self.receipts)
            && self.receipts.iter().all(ShadowSealReceipt::is_valid)
    }
}

impl AsyncShadowSealer {
    pub fn start(directory: impl AsRef<Path>) -> Result<Self, HotEngineError> {
        Self::start_with_queue_depth(directory, SHADOW_SEALER_QUEUE_DEPTH)
    }

    pub fn start_with_queue_depth(
        directory: impl AsRef<Path>,
        queue_depth: usize,
    ) -> Result<Self, HotEngineError> {
        Self::start_internal(directory, queue_depth, true)
    }

    /// Start an append-only segmented WAL shadow sealer that omits per-artifact
    /// compatibility `.bin` files and anchors receipts to the committed WAL
    /// segment directly.
    pub fn start_wal_only(
        directory: impl AsRef<Path>,
        queue_depth: usize,
    ) -> Result<Self, HotEngineError> {
        Self::start_internal(directory, queue_depth, false)
    }

    fn start_internal(
        directory: impl AsRef<Path>,
        queue_depth: usize,
        materialize_compat_files: bool,
    ) -> Result<Self, HotEngineError> {
        let directory = directory.as_ref().to_path_buf();
        std::fs::create_dir_all(&directory).map_err(|_| HotEngineError::SealFailed)?;
        let queue_depth = queue_depth.max(1);
        // Build the runtime before spawning the worker.  A background
        // `expect` could otherwise let `start()` return success and panic
        // later, leaving callers with a dead sealer and no typed failure.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| HotEngineError::SealFailed)?;
        let wal = ShadowWalLog::open(&directory)?;
        let (sender, receiver) = mpsc::channel(queue_depth);
        let join = std::thread::Builder::new()
            .name("aegis-async-shadow-sealer".to_string())
            .spawn(move || {
                runtime.block_on(shadow_sealer_loop(
                    directory,
                    wal,
                    receiver,
                    materialize_compat_files,
                ));
            })
            .map_err(|_| HotEngineError::SealFailed)?;
        Ok(Self {
            sender,
            queue_depth,
            queued_admissions: Arc::new(AtomicU64::new(0)),
            backpressure_rejections: Arc::new(AtomicU64::new(0)),
            join: Some(join),
            #[cfg(test)]
            paused_receiver: None,
        })
    }

    #[cfg(test)]
    pub fn start_paused_for_backpressure_test(queue_depth: usize) -> Self {
        let queue_depth = queue_depth.max(1);
        let (sender, receiver) = mpsc::channel(queue_depth);
        Self {
            sender,
            queue_depth,
            queued_admissions: Arc::new(AtomicU64::new(0)),
            backpressure_rejections: Arc::new(AtomicU64::new(0)),
            join: None,
            paused_receiver: Some(receiver),
        }
    }

    pub fn try_submit(
        &self,
        arena: &InMemoryEvidenceArena,
        handle: EvidenceHandle,
    ) -> Result<ShadowSealAdmission, HotEngineError> {
        if !handle.is_valid() {
            return Err(HotEngineError::InvalidHandle);
        }
        let payload = arena.payload_arc(&handle)?;
        let (tx, rx) = oneshot::channel();
        match self.sender.try_send(ShadowSealCommand::Seal(
            ShadowSealRequest { handle, payload },
            tx,
        )) {
            Ok(()) => {
                self.queued_admissions.fetch_add(1, Ordering::Relaxed);
                Ok(ShadowSealAdmission::Queued(rx))
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                let sequence = self
                    .backpressure_rejections
                    .fetch_add(1, Ordering::Relaxed)
                    .saturating_add(1);
                Ok(ShadowSealAdmission::Backpressured(
                    shadow_seal_backpressure_record(handle, self.queue_depth, sequence),
                ))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(HotEngineError::SealerClosed),
        }
    }

    pub fn submit(
        &self,
        arena: &InMemoryEvidenceArena,
        handle: EvidenceHandle,
    ) -> Result<oneshot::Receiver<Result<ShadowSealReceipt, HotEngineError>>, HotEngineError> {
        match self.try_submit(arena, handle)? {
            ShadowSealAdmission::Queued(receiver) => Ok(receiver),
            ShadowSealAdmission::Backpressured(_) => Err(HotEngineError::SealerBackpressure),
        }
    }

    pub fn flush_blocking(&self) -> Result<ShadowSealBatchReceipt, HotEngineError> {
        let (tx, rx) = oneshot::channel();
        self.sender
            .blocking_send(ShadowSealCommand::Flush(tx))
            .map_err(|_| HotEngineError::SealerClosed)?;
        rx.blocking_recv()
            .map_err(|_| HotEngineError::SealerClosed)?
    }

    pub fn stats(&self) -> ShadowSealerStats {
        ShadowSealerStats {
            queue_depth: self.queue_depth,
            queued_admissions: self.queued_admissions.load(Ordering::Relaxed),
            backpressure_rejections: self.backpressure_rejections.load(Ordering::Relaxed),
        }
    }
}

impl Drop for AsyncShadowSealer {
    fn drop(&mut self) {
        if self.join.is_some() {
            let _ = self.sender.blocking_send(ShadowSealCommand::Shutdown);
        } else {
            let _ = self.sender.try_send(ShadowSealCommand::Shutdown);
        }
        #[cfg(test)]
        let _ = self.paused_receiver.take();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Record recovered from a segmented append-only shadow WAL after crash or reopen.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveredWalRecord {
    pub slot: u32,
    pub generation: u32,
    pub artifact_hash: ArtifactHash,
    pub storage_ref_hash: ArtifactHash,
    pub payload: Vec<u8>,
}

/// Segmented append-only Write-Ahead Log (WAL) backing [`AsyncShadowSealer`]
/// group commits with BLAKE3 per-record integrity MACs and bounded segment retention.
pub struct ShadowWalLog {
    directory: PathBuf,
    max_segment_bytes: u64,
    max_retained_segments: usize,
    next_segment_id: u64,
    current_segment_path: PathBuf,
    current_segment_bytes: u64,
    active_file: File,
    retained_segments: VecDeque<PathBuf>,
}

impl ShadowWalLog {
    /// Open or resume the shadow WAL in `directory` using the default 64 MiB
    /// segment size and 4-segment retention cap.
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, HotEngineError> {
        Self::open_with_limits(
            directory,
            SHADOW_WAL_DEFAULT_SEGMENT_BYTES,
            SHADOW_WAL_MAX_RETAINED_SEGMENTS,
        )
    }

    /// Open a shadow WAL with custom segment rotation and retention limits.
    pub fn open_with_limits(
        directory: impl AsRef<Path>,
        max_segment_bytes: u64,
        max_retained_segments: usize,
    ) -> Result<Self, HotEngineError> {
        let directory = directory.as_ref().to_path_buf();
        std::fs::create_dir_all(&directory).map_err(|_| HotEngineError::SealFailed)?;
        let existing = list_wal_segments(&directory)?;
        let mut retained = VecDeque::new();
        for (id, path) in &existing {
            let _ = id;
            retained.push_back(path.clone());
        }
        let max_retained_segments = max_retained_segments.max(1);
        while retained.len() > max_retained_segments {
            if let Some(old) = retained.pop_front() {
                let _ = std::fs::remove_file(old);
            }
        }
        let next_id = existing.last().map_or(1, |(id, _)| id.saturating_add(1));
        let segment_path = wal_segment_path(&directory, next_id);
        let active_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&segment_path)
            .map_err(|_| HotEngineError::SealFailed)?;
        retained.push_back(segment_path.clone());
        while retained.len() > max_retained_segments {
            if let Some(old) = retained.pop_front()
                && old != segment_path
            {
                let _ = std::fs::remove_file(old);
            }
        }
        Ok(Self {
            directory,
            max_segment_bytes: max_segment_bytes.max(1024),
            max_retained_segments,
            next_segment_id: next_id.saturating_add(1),
            current_segment_path: segment_path,
            current_segment_bytes: 0,
            active_file,
            retained_segments: retained,
        })
    }

    pub fn current_segment_path(&self) -> &Path {
        self.current_segment_path.as_path()
    }

    fn rotate_if_needed(&mut self, incoming_bytes: usize) -> Result<(), HotEngineError> {
        let next_size = self
            .current_segment_bytes
            .saturating_add(incoming_bytes as u64);
        if self.current_segment_bytes == 0 || next_size <= self.max_segment_bytes {
            return Ok(());
        }
        let seg_id = self.next_segment_id;
        self.next_segment_id = self.next_segment_id.saturating_add(1);
        let next_path = wal_segment_path(&self.directory, seg_id);
        let next_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&next_path)
            .map_err(|_| HotEngineError::SealFailed)?;
        self.active_file = next_file;
        self.current_segment_path = next_path.clone();
        self.current_segment_bytes = 0;
        self.retained_segments.push_back(next_path);
        while self.retained_segments.len() > self.max_retained_segments {
            if let Some(old) = self.retained_segments.pop_front()
                && old != self.current_segment_path
            {
                let _ = std::fs::remove_file(old);
            }
        }
        Ok(())
    }

    /// Encode and durably append a batch of shadow seal requests in a single
    /// write + platform durability barrier (`F_FULLFSYNC`/`fdatasync`/`FlushFileBuffers`).
    fn append_batch_synced(
        &mut self,
        requests: &[ShadowSealRequest],
        staging: &mut Vec<u8>,
    ) -> Result<PathBuf, HotEngineError> {
        if requests.is_empty() {
            return Ok(self.current_segment_path.clone());
        }
        staging.clear();
        let total_hint: usize = requests
            .iter()
            .map(|r| SHADOW_WAL_HEADER_BYTES + r.payload.len() + SHADOW_WAL_MAC_BYTES)
            .sum();
        if staging.capacity() < total_hint {
            staging.reserve(total_hint - staging.capacity());
        }
        for req in requests {
            encode_wal_record(req, staging);
        }
        self.rotate_if_needed(staging.len())?;
        {
            let mut buffered = BufWriter::new(&self.active_file);
            buffered
                .write_all(staging)
                .map_err(|_| HotEngineError::SealFailed)?;
            buffered.flush().map_err(|_| HotEngineError::SealFailed)?;
        }
        sync_wal_durability(&self.active_file)?;
        self.current_segment_bytes = self
            .current_segment_bytes
            .saturating_add(staging.len() as u64);
        Ok(self.current_segment_path.clone())
    }
}

fn sync_wal_durability(file: &File) -> Result<(), HotEngineError> {
    #[cfg(target_os = "linux")]
    {
        file.sync_data().map_err(|_| HotEngineError::SealFailed)
    }
    #[cfg(not(target_os = "linux"))]
    {
        // On macOS (`F_FULLFSYNC`) and Windows (`FlushFileBuffers`), `sync_all`
        // issues the full physical durability barrier matching prior semantics.
        file.sync_all().map_err(|_| HotEngineError::SealFailed)
    }
}

fn wal_segment_path(directory: &Path, segment_id: u64) -> PathBuf {
    directory.join(format!("wal-{segment_id:08}.seg"))
}

fn parse_wal_segment_id(path: &Path) -> Option<u64> {
    let name = path.file_name()?.to_str()?;
    let rest = name.strip_prefix("wal-")?.strip_suffix(".seg")?;
    rest.parse::<u64>().ok()
}

fn list_wal_segments(directory: &Path) -> Result<Vec<(u64, PathBuf)>, HotEngineError> {
    let entries = std::fs::read_dir(directory).map_err(|_| HotEngineError::SealFailed)?;
    let mut segments = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| HotEngineError::SealFailed)?;
        let path = entry.path();
        if let Some(id) = parse_wal_segment_id(&path) {
            segments.push((id, path));
        }
    }
    segments.sort_by_key(|(id, _)| *id);
    Ok(segments)
}

fn encode_wal_record(request: &ShadowSealRequest, out: &mut Vec<u8>) {
    let payload = request.payload.as_slice();
    let payload_len = payload.len() as u64;
    let start = out.len();
    out.extend_from_slice(SHADOW_WAL_MAGIC);
    out.extend_from_slice(&request.handle.slot.to_le_bytes());
    out.extend_from_slice(&request.handle.generation.to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&request.handle.artifact_hash);
    out.extend_from_slice(&request.handle.storage_ref_hash);
    out.extend_from_slice(payload);
    let mac = blake3::hash(&out[start..]);
    out.extend_from_slice(mac.as_bytes());
}

/// Recover the longest intact prefix of WAL records across segments in `directory`,
/// stopping cleanly at any truncated or corrupted tail record caused by an unclean crash.
pub fn recover_shadow_wal(
    directory: impl AsRef<Path>,
) -> Result<Vec<RecoveredWalRecord>, HotEngineError> {
    let segments = list_wal_segments(directory.as_ref())?;
    let mut recovered = Vec::new();
    let mut buf = Vec::new();
    for (_id, seg_path) in segments {
        buf.clear();
        let mut file = File::open(&seg_path).map_err(|_| HotEngineError::SealFailed)?;
        file.read_to_end(&mut buf)
            .map_err(|_| HotEngineError::SealFailed)?;
        let mut cursor = 0usize;
        let mut segment_hit_torn_tail = false;
        while cursor < buf.len() {
            if buf.len() - cursor < SHADOW_WAL_HEADER_BYTES {
                segment_hit_torn_tail = true;
                break;
            }
            let header = &buf[cursor..cursor + SHADOW_WAL_HEADER_BYTES];
            if &header[0..8] != SHADOW_WAL_MAGIC {
                segment_hit_torn_tail = true;
                break;
            }
            let slot = u32::from_le_bytes(header[8..12].try_into().expect("4 bytes"));
            let generation = u32::from_le_bytes(header[12..16].try_into().expect("4 bytes"));
            let payload_len_u64 = u64::from_le_bytes(header[16..24].try_into().expect("8 bytes"));
            let Ok(payload_len) = usize::try_from(payload_len_u64) else {
                segment_hit_torn_tail = true;
                break;
            };
            let record_len = match SHADOW_WAL_HEADER_BYTES
                .checked_add(payload_len)
                .and_then(|n| n.checked_add(SHADOW_WAL_MAC_BYTES))
            {
                Some(len) => len,
                None => {
                    segment_hit_torn_tail = true;
                    break;
                }
            };
            if payload_len == 0
                || payload_len > DEFAULT_MAX_ARTIFACT_BYTES
                || buf.len() - cursor < record_len
            {
                segment_hit_torn_tail = true;
                break;
            }
            let mac_offset = cursor + SHADOW_WAL_HEADER_BYTES + payload_len;
            let computed_mac = blake3::hash(&buf[cursor..mac_offset]);
            let stored_mac = &buf[mac_offset..mac_offset + SHADOW_WAL_MAC_BYTES];
            if computed_mac.as_bytes() != stored_mac {
                segment_hit_torn_tail = true;
                break;
            }
            let mut artifact_hash = [0u8; 32];
            artifact_hash.copy_from_slice(&header[24..56]);
            let mut storage_ref_hash = [0u8; 32];
            storage_ref_hash.copy_from_slice(&header[56..88]);
            let payload = buf[cursor + SHADOW_WAL_HEADER_BYTES..mac_offset].to_vec();
            if *blake3::hash(&payload).as_bytes() != artifact_hash
                || storage_ref_hash != arena_storage_ref_hash(slot, generation, artifact_hash)
            {
                segment_hit_torn_tail = true;
                break;
            }
            recovered.push(RecoveredWalRecord {
                slot,
                generation,
                artifact_hash,
                storage_ref_hash,
                payload,
            });
            cursor += record_len;
        }
        if segment_hit_torn_tail {
            break;
        }
    }
    Ok(recovered)
}

async fn shadow_sealer_loop(
    directory: PathBuf,
    mut wal: ShadowWalLog,
    mut receiver: mpsc::Receiver<ShadowSealCommand>,
    materialize_compat_files: bool,
) {
    let mut pending = Vec::new();
    let mut pending_bytes = 0_u64;
    let mut batch_requests: Vec<ShadowSealRequest> = Vec::with_capacity(SHADOW_WAL_GROUP_MAX_BATCH);
    let mut batch_reply_txs: Vec<oneshot::Sender<Result<ShadowSealReceipt, HotEngineError>>> =
        Vec::with_capacity(SHADOW_WAL_GROUP_MAX_BATCH);
    let mut wal_staging = Vec::with_capacity(256 * 1024);
    let mut materialized_compat_keys: HashSet<(u32, u32, [u8; 8])> = HashSet::new();

    loop {
        let first = match receiver.recv().await {
            Some(cmd) => cmd,
            None => break,
        };
        let mut trailing_flush = None;
        let mut saw_shutdown = false;

        match first {
            ShadowSealCommand::Seal(req, tx) => {
                batch_requests.push(req);
                batch_reply_txs.push(tx);
            }
            ShadowSealCommand::Flush(tx) => trailing_flush = Some(tx),
            ShadowSealCommand::Shutdown => saw_shutdown = true,
        }

        if trailing_flush.is_none() && !saw_shutdown {
            // Drain everything already queued immediately up to SHADOW_WAL_GROUP_MAX_BATCH.
            while batch_requests.len() < SHADOW_WAL_GROUP_MAX_BATCH {
                match receiver.try_recv() {
                    Ok(ShadowSealCommand::Seal(req, tx)) => {
                        batch_requests.push(req);
                        batch_reply_txs.push(tx);
                    }
                    Ok(ShadowSealCommand::Flush(tx)) => {
                        trailing_flush = Some(tx);
                        break;
                    }
                    Ok(ShadowSealCommand::Shutdown) => {
                        saw_shutdown = true;
                        break;
                    }
                    Err(_) => break,
                }
            }

            // Adaptive group-commit window: wait up to 2 ms to accumulate 64..256 records
            // when the queue did not already contain a full batch.
            if batch_requests.len() < SHADOW_WAL_GROUP_MIN_BATCH
                && trailing_flush.is_none()
                && !saw_shutdown
            {
                let deadline = tokio::time::Instant::now() + SHADOW_WAL_GROUP_MAX_WAIT;
                while batch_requests.len() < SHADOW_WAL_GROUP_MAX_BATCH {
                    match tokio::time::timeout_at(deadline, receiver.recv()).await {
                        Ok(Some(ShadowSealCommand::Seal(req, tx))) => {
                            batch_requests.push(req);
                            batch_reply_txs.push(tx);
                            while batch_requests.len() < SHADOW_WAL_GROUP_MAX_BATCH {
                                match receiver.try_recv() {
                                    Ok(ShadowSealCommand::Seal(r, t)) => {
                                        batch_requests.push(r);
                                        batch_reply_txs.push(t);
                                    }
                                    Ok(ShadowSealCommand::Flush(t)) => {
                                        trailing_flush = Some(t);
                                        break;
                                    }
                                    Ok(ShadowSealCommand::Shutdown) => {
                                        saw_shutdown = true;
                                        break;
                                    }
                                    Err(_) => break,
                                }
                            }
                            if trailing_flush.is_some()
                                || saw_shutdown
                                || batch_requests.len() >= SHADOW_WAL_GROUP_MIN_BATCH
                            {
                                break;
                            }
                        }
                        Ok(Some(ShadowSealCommand::Flush(tx))) => {
                            trailing_flush = Some(tx);
                            break;
                        }
                        Ok(Some(ShadowSealCommand::Shutdown)) | Ok(None) => {
                            saw_shutdown = true;
                            break;
                        }
                        Err(_) => break,
                    }
                }
            }
        }

        if !batch_requests.is_empty() {
            let wal_result = wal.append_batch_synced(&batch_requests, &mut wal_staging);
            match wal_result {
                Ok(segment_path) => {
                    for (req, tx) in batch_requests.drain(..).zip(batch_reply_txs.drain(..)) {
                        let receipt = finalize_group_commit_receipt(
                            &directory,
                            &segment_path,
                            &req,
                            materialize_compat_files,
                            &mut materialized_compat_keys,
                        );
                        if let Ok(ok_receipt) = &receipt {
                            pending_bytes = pending_bytes.saturating_add(ok_receipt.byte_len);
                            pending.push(ok_receipt.clone());
                            if pending_bytes >= DEFAULT_SEAL_BATCH_BYTES as u64 {
                                pending.clear();
                                pending_bytes = 0;
                            }
                        }
                        let _ = tx.send(receipt);
                    }
                }
                Err(err) => {
                    batch_requests.clear();
                    for tx in batch_reply_txs.drain(..) {
                        let _ = tx.send(Err(err.clone()));
                    }
                }
            }
        }

        if let Some(flush_tx) = trailing_flush {
            let receipt = batch_receipt(&pending);
            pending.clear();
            pending_bytes = 0;
            let _ = flush_tx.send(Ok(receipt));
        }

        if saw_shutdown {
            break;
        }
    }
}

fn finalize_group_commit_receipt(
    directory: &Path,
    wal_segment_path: &Path,
    request: &ShadowSealRequest,
    materialize_compat_files: bool,
    materialized_compat_keys: &mut HashSet<(u32, u32, [u8; 8])>,
) -> Result<ShadowSealReceipt, HotEngineError> {
    let path = if materialize_compat_files {
        let file_name = format!(
            "{:08x}-{:08x}-{}.bin",
            request.handle.slot,
            request.handle.generation,
            hex_hash_prefix(&request.handle.artifact_hash)
        );
        let bin_path = directory.join(file_name);
        let mut prefix = [0u8; 8];
        prefix.copy_from_slice(&request.handle.artifact_hash[..8]);
        let key = (request.handle.slot, request.handle.generation, prefix);
        if !materialized_compat_keys.contains(&key) {
            if materialized_compat_keys.len() >= 8192 {
                materialized_compat_keys.clear();
            }
            // Write compatibility `.bin` artifact without a second per-file fsync
            // because durability is already guaranteed by the WAL group-commit barrier.
            std::fs::write(&bin_path, request.payload.as_slice())
                .map_err(|_| HotEngineError::SealFailed)?;
            materialized_compat_keys.insert(key);
        }
        bin_path
    } else {
        wal_segment_path.to_path_buf()
    };

    let seal_hash = shadow_seal_receipt_hash(
        request.handle.slot,
        request.handle.generation,
        request.handle.byte_len,
        request.handle.artifact_hash,
        &path,
    );
    Ok(ShadowSealReceipt {
        slot: request.handle.slot,
        generation: request.handle.generation,
        byte_len: request.handle.byte_len,
        artifact_hash: request.handle.artifact_hash,
        file_path: path,
        seal_hash,
    })
}

fn batch_receipt(receipts: &[ShadowSealReceipt]) -> ShadowSealBatchReceipt {
    let total_bytes = receipts.iter().map(|receipt| receipt.byte_len).sum();
    let batch_hash = shadow_seal_batch_hash(receipts);
    ShadowSealBatchReceipt {
        receipt_count: receipts.len(),
        total_bytes,
        batch_hash,
        receipts: receipts.to_vec(),
    }
}

pub fn simd_blake3_hash(bytes: &[u8]) -> ArtifactHash {
    *blake3::hash(bytes).as_bytes()
}

pub fn arena_storage_ref_hash(
    slot: u32,
    generation: u32,
    artifact_hash: ArtifactHash,
) -> ArtifactHash {
    let mut hasher = Hasher::new();
    hasher.update(b"aegis-hot-arena-storage-ref-v1");
    hasher.update(&slot.to_le_bytes());
    hasher.update(&generation.to_le_bytes());
    hasher.update(&artifact_hash);
    *hasher.finalize().as_bytes()
}

pub fn shadow_seal_receipt_hash(
    slot: u32,
    generation: u32,
    byte_len: u64,
    artifact_hash: ArtifactHash,
    path: &Path,
) -> ArtifactHash {
    let mut hasher = Hasher::new();
    hasher.update(b"aegis-shadow-seal-receipt-v1");
    hasher.update(&slot.to_le_bytes());
    hasher.update(&generation.to_le_bytes());
    hasher.update(&byte_len.to_le_bytes());
    hasher.update(&artifact_hash);
    hasher.update(path.to_string_lossy().as_bytes());
    *hasher.finalize().as_bytes()
}

pub fn shadow_seal_batch_hash(receipts: &[ShadowSealReceipt]) -> ArtifactHash {
    let mut hasher = Hasher::new();
    hasher.update(b"aegis-shadow-seal-batch-v1");
    hasher.update(&(receipts.len() as u64).to_le_bytes());
    for receipt in receipts {
        hasher.update(&receipt.seal_hash);
        hasher.update(&receipt.artifact_hash);
        hasher.update(&receipt.byte_len.to_le_bytes());
    }
    *hasher.finalize().as_bytes()
}

pub fn shadow_seal_backpressure_hash(
    slot: u32,
    generation: u32,
    byte_len: u64,
    artifact_hash: ArtifactHash,
    storage_ref_hash: ArtifactHash,
    queue_depth: usize,
    backpressure_sequence: u64,
) -> ArtifactHash {
    let mut hasher = Hasher::new();
    hasher.update(b"aegis-shadow-seal-backpressure-v1");
    hasher.update(&slot.to_le_bytes());
    hasher.update(&generation.to_le_bytes());
    hasher.update(&byte_len.to_le_bytes());
    hasher.update(&artifact_hash);
    hasher.update(&storage_ref_hash);
    hasher.update(&(queue_depth as u64).to_le_bytes());
    hasher.update(&backpressure_sequence.to_le_bytes());
    *hasher.finalize().as_bytes()
}

pub fn shadow_seal_backpressure_record(
    handle: EvidenceHandle,
    queue_depth: usize,
    backpressure_sequence: u64,
) -> ShadowSealBackpressureRecord {
    let backpressure_hash = shadow_seal_backpressure_hash(
        handle.slot,
        handle.generation,
        handle.byte_len,
        handle.artifact_hash,
        handle.storage_ref_hash,
        queue_depth,
        backpressure_sequence,
    );
    ShadowSealBackpressureRecord {
        slot: handle.slot,
        generation: handle.generation,
        byte_len: handle.byte_len,
        artifact_hash: handle.artifact_hash,
        storage_ref_hash: handle.storage_ref_hash,
        queue_depth,
        backpressure_sequence,
        backpressure_hash,
    }
}

impl ShadowSealBackpressureRecord {
    pub fn is_valid(&self) -> bool {
        self.generation > 0
            && self.byte_len > 0
            && self.queue_depth > 0
            && self.backpressure_sequence > 0
            && nonzero_hash(&self.artifact_hash)
            && nonzero_hash(&self.storage_ref_hash)
            && self.storage_ref_hash
                == arena_storage_ref_hash(self.slot, self.generation, self.artifact_hash)
            && self.backpressure_hash
                == shadow_seal_backpressure_hash(
                    self.slot,
                    self.generation,
                    self.byte_len,
                    self.artifact_hash,
                    self.storage_ref_hash,
                    self.queue_depth,
                    self.backpressure_sequence,
                )
    }
}

fn hex_hash_prefix(hash: &ArtifactHash) -> String {
    hash[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
}

fn nonzero_hash(hash: &ArtifactHash) -> bool {
    hash.iter().any(|byte| *byte != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_test_dir(tag: &str) -> PathBuf {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "aegis-hot-engine-{tag}-{}-{unique}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create wal test dir");
        dir
    }

    #[test]
    fn wal_group_commit_and_torn_tail_crash_recovery_preserve_intact_prefix() {
        let dir = unique_test_dir("torn-tail");
        let arena = InMemoryEvidenceArena::new(TrustLevel::Prod, 1024 * 1024, 1024 * 1024);
        let mut expected = Vec::new();
        {
            let mut wal = ShadowWalLog::open_with_limits(&dir, 4096, 4).expect("open wal");
            let mut staging = Vec::new();
            let mut batch = Vec::new();
            for i in 0..10u32 {
                let payload = vec![(i as u8).wrapping_mul(29).wrapping_add(7); 200];
                let handle = arena.commit(&payload).expect("commit");
                let arc_payload = arena.payload_arc(&handle).expect("payload");
                expected.push((handle, payload));
                batch.push(ShadowSealRequest {
                    handle,
                    payload: arc_payload,
                });
            }
            wal.append_batch_synced(&batch, &mut staging)
                .expect("append wal batch");
        }

        // Simulate crash leaving torn truncated record + corrupted tail bytes on the last segment
        let mut segments = list_wal_segments(&dir).expect("list wal");
        assert!(!segments.is_empty());
        let (_last_id, last_seg) = segments.pop().expect("last segment");
        {
            let mut file = OpenOptions::new()
                .append(true)
                .open(&last_seg)
                .expect("open last seg for tear");
            // Truncated magic + half header + garbage payload (unflushed torn tail)
            file.write_all(b"AEGWAL01\x01\x00\x00\x00\x01\x00\x00\x00partial-crash-tail")
                .expect("write torn tail");
            file.flush().expect("flush torn tail");
        }

        let recovered = recover_shadow_wal(&dir).expect("recover intact prefix");
        assert_eq!(recovered.len(), expected.len());
        for (rec, (handle, payload)) in recovered.iter().zip(expected.iter()) {
            assert_eq!(rec.slot, handle.slot);
            assert_eq!(rec.generation, handle.generation);
            assert_eq!(rec.artifact_hash, handle.artifact_hash);
            assert_eq!(rec.storage_ref_hash, handle.storage_ref_hash);
            assert_eq!(&rec.payload, payload);
        }

        // Corrupt middle record in a fresh test dir -> stops strictly before corrupted record
        let corrupt_dir = unique_test_dir("corrupt-mac");
        {
            let mut wal = ShadowWalLog::open_with_limits(&corrupt_dir, 64 * 1024, 4).expect("wal");
            let mut staging = Vec::new();
            for i in 0..4u32 {
                let payload = vec![0x40 + i as u8; 128];
                let handle = arena.commit(&payload).expect("commit");
                let arc_payload = arena.payload_arc(&handle).expect("payload");
                wal.append_batch_synced(
                    &[ShadowSealRequest {
                        handle,
                        payload: arc_payload,
                    }],
                    &mut staging,
                )
                .expect("append");
            }
        }
        let seg_path = list_wal_segments(&corrupt_dir).expect("list")[0].1.clone();
        let mut raw = std::fs::read(&seg_path).expect("read seg");
        // Flip one byte inside the 3rd record (records 0 and 1 precede it)
        let record_size = SHADOW_WAL_HEADER_BYTES + 128 + SHADOW_WAL_MAC_BYTES;
        raw[record_size * 2 + SHADOW_WAL_HEADER_BYTES + 10] ^= 0xFF;
        std::fs::write(&seg_path, &raw).expect("corrupt write");
        let recovered_prefix = recover_shadow_wal(&corrupt_dir).expect("recover prefix");
        assert_eq!(recovered_prefix.len(), 2);

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&corrupt_dir);
    }

    #[test]
    fn async_shadow_sealer_wal_only_and_group_commit_burst_succeed() {
        let dir = unique_test_dir("group-burst");
        let arena = InMemoryEvidenceArena::new(TrustLevel::Prod, 1024 * 1024, 1024 * 1024);
        let sealer = AsyncShadowSealer::start_wal_only(&dir, 512).expect("start wal only");
        let mut rxs = Vec::with_capacity(96);
        for i in 0..96u32 {
            let payload = format!("wal-group-payload-{i}").into_bytes();
            let handle = arena.commit(&payload).expect("commit");
            rxs.push((handle, sealer.submit(&arena, handle).expect("submit")));
        }
        for (handle, rx) in rxs {
            let receipt = rx.blocking_recv().expect("recv").expect("receipt");
            assert!(receipt.is_valid());
            assert_eq!(receipt.slot, handle.slot);
            assert_eq!(receipt.generation, handle.generation);
            assert_eq!(receipt.artifact_hash, handle.artifact_hash);
        }
        let batch = sealer.flush_blocking().expect("flush");
        assert_eq!(batch.receipt_count, 96);
        assert!(batch.is_valid());

        let recovered = recover_shadow_wal(&dir).expect("recover wal");
        assert_eq!(recovered.len(), 96);

        drop(sealer);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
