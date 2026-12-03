use memmap2::{MmapMut, MmapOptions};
use std::fs::OpenOptions;
use std::sync::atomic::{AtomicU64, Ordering, fence};

pub const SEQLOCK_HEADER_BYTES: usize = if cfg!(target_arch = "aarch64") {
    128
} else {
    64
};
const SEQLOCK_MAGIC: u64 = 0xAE61_55EC_10C4_0001;

#[repr(C, align(64))]
pub struct SharedMemoryRegion {
    pub ptr: *mut u8,
    pub size: usize,
    pub alignment: usize,
}

impl SharedMemoryRegion {
    pub fn is_aligned(&self) -> bool {
        (self.ptr as usize).is_multiple_of(self.alignment)
    }
}

pub fn validate_region(region: &SharedMemoryRegion) -> Result<(), &'static str> {
    if region.ptr.is_null() {
        return Err("null region pointer");
    }
    if region.size == 0 {
        return Err("zero-sized region");
    }
    if !matches!(region.alignment, 64 | 128) {
        return Err("unsupported region alignment");
    }
    if !region.alignment.is_power_of_two() {
        return Err("invalid alignment");
    }
    if !region.is_aligned() {
        return Err("misaligned region");
    }
    Ok(())
}

pub fn region_capacity(region: &SharedMemoryRegion) -> usize {
    if region.alignment == 0 {
        return 0;
    }
    region.size - (region.size % region.alignment)
}

pub fn region_is_64_aligned(region: &SharedMemoryRegion) -> bool {
    region.alignment == 64 && region.is_aligned()
}

pub fn region_is_cache_line_aligned(region: &SharedMemoryRegion) -> bool {
    matches!(region.alignment, 64 | 128) && region.is_aligned()
}

pub fn create_region(
    path: &str,
    size: usize,
    alignment: usize,
) -> Result<(MmapMut, SharedMemoryRegion), &'static str> {
    if path.is_empty() {
        return Err("empty region path");
    }
    if size == 0 || alignment == 0 || !alignment.is_power_of_two() {
        return Err("invalid region parameters");
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW).mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path).map_err(|_| "failed to open backing file")?;

    let meta = file.metadata().map_err(|_| "failed to stat backing file")?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err("backing path must be a regular non-symlink file");
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err("backing path must not be a reparse point");
        }
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // Enforce owner-only 0o600 permissions on fd even if file pre-existed.
        if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
            return Err("failed to tighten backing file permissions");
        }
    }

    file.set_len(size as u64)
        .map_err(|_| "failed to set region size")?;

    // SAFETY: `file` was opened with read+write access (lines 60-64) and
    // `set_len(size)` resizes it to exactly `size` bytes. `MmapOptions::len(size)`
    // ties the mapping's claimed length to that file size, so the mapping can
    // never extend past the file. Validation (`validate_region` at line 83)
    // checks the resulting region. `map_mut` produces the sole mutable alias
    // for this file (no other consumer holds a borrow) and `mmap` is the only
    // owner; the resulting `SharedMemoryRegion.ptr: *mut u8` is freshly
    // obtained and not aliased by any existing `&mut` reference in this scope.
    // Re-validated on next `open_shm` call before any concurrent input produces
    // a pointer-validity violation.
    let mut mmap = unsafe {
        MmapOptions::new()
            .len(size)
            .map_mut(&file)
            .map_err(|_| "failed to map region")?
    };
    let ptr = mmap.as_mut_ptr();

    let region = SharedMemoryRegion {
        ptr,
        size,
        alignment,
    };
    validate_region(&region)?;

    Ok((mmap, region))
}

const SPIN_CLOCK_BATCH: usize = 16;

pub fn hybrid_poll_until<F>(predicate: F, spin_duration: std::time::Duration) -> bool
where
    F: Fn() -> bool,
{
    if predicate() {
        return true;
    }
    if !spin_duration.is_zero() {
        let start = std::time::Instant::now();
        // 1. Spin-lock phase (batch predicate checks to avoid hammering OS clock every cycle)
        while start.elapsed() < spin_duration {
            for _ in 0..SPIN_CLOCK_BATCH {
                if predicate() {
                    return true;
                }
                std::hint::spin_loop();
            }
        }
    }

    // 2. Fallback to yields and short sleeps
    let mut backoff = 1;
    while !predicate() {
        if backoff < 10 {
            std::thread::yield_now();
        } else {
            std::thread::sleep(std::time::Duration::from_micros(50));
        }
        backoff += 1;
    }
    true
}

/// Bounded synchronous hybrid spin-then-park poller that returns `false` once
/// `max_wait` elapses instead of spinning forever on a dead producer.
pub fn hybrid_poll_until_bounded<F>(
    predicate: F,
    spin_duration: std::time::Duration,
    max_wait: std::time::Duration,
) -> bool
where
    F: Fn() -> bool,
{
    if predicate() {
        return true;
    }
    let start = std::time::Instant::now();
    let spin_cap = spin_duration.min(max_wait);
    if !spin_cap.is_zero() {
        while start.elapsed() < spin_cap {
            for _ in 0..SPIN_CLOCK_BATCH {
                if predicate() {
                    return true;
                }
                std::hint::spin_loop();
            }
        }
    }
    let mut backoff = 0u32;
    loop {
        if predicate() {
            return true;
        }
        if start.elapsed() >= max_wait {
            return predicate();
        }
        if backoff < 8 {
            std::thread::yield_now();
        } else {
            let remaining = max_wait.saturating_sub(start.elapsed());
            std::thread::sleep(remaining.min(std::time::Duration::from_micros(50)));
        }
        backoff = backoff.saturating_add(1);
    }
}

/// Async-friendly poller that yields to the Tokio scheduler instead of blocking
/// worker threads with `std::thread::sleep`.
pub async fn hybrid_poll_until_async<F>(
    predicate: F,
    spin_duration: std::time::Duration,
    max_wait: std::time::Duration,
) -> bool
where
    F: Fn() -> bool,
{
    if predicate() {
        return true;
    }
    let start = std::time::Instant::now();
    let spin_cap = spin_duration
        .min(std::time::Duration::from_micros(25))
        .min(max_wait);
    if !spin_cap.is_zero() {
        while start.elapsed() < spin_cap {
            for _ in 0..SPIN_CLOCK_BATCH {
                if predicate() {
                    return true;
                }
                std::hint::spin_loop();
            }
        }
    }
    let mut backoff = 0u32;
    loop {
        if predicate() {
            return true;
        }
        if start.elapsed() >= max_wait {
            return predicate();
        }
        if backoff < 4 {
            tokio::task::yield_now().await;
        } else {
            let remaining = max_wait.saturating_sub(start.elapsed());
            tokio::time::sleep(remaining.min(std::time::Duration::from_micros(200))).await;
        }
        backoff = backoff.saturating_add(1);
    }
}

/// Cache-line-aligned atomic seqlock header (128B on `aarch64`, 64B elsewhere)
/// placed at the start of a `SharedMemoryRegion` so readers never observe torn payloads.
#[cfg_attr(target_arch = "aarch64", repr(C, align(128)))]
#[cfg_attr(not(target_arch = "aarch64"), repr(C, align(64)))]
pub struct SeqlockRegionHeader {
    pub magic: AtomicU64,
    pub sequence: AtomicU64,
    pub payload_len: AtomicU64,
    pub blake3_words: [AtomicU64; 4],
    pub reserved: AtomicU64,
}

const _: () = assert!(std::mem::size_of::<SeqlockRegionHeader>() == SEQLOCK_HEADER_BYTES);

/// Publish `payload` into `region` using an odd/even atomic seqlock protocol
/// with uniform `AtomicU64`-only body slots (zero mixed-size atomic UB in the
/// Rust/LLVM/C++20 memory model) and BLAKE3 integrity tag binding.
///
/// # Safety
///
/// `region` must point to a live, writable mapping of at least `region.size`
/// bytes aligned to `align_of::<SeqlockRegionHeader>()` (64B on `x86_64`,
/// 128B on `aarch64`), and concurrent writers must coordinate externally
/// (single-writer / multi-reader seqlock contract).
pub unsafe fn write_seqlock_frame(
    region: &SharedMemoryRegion,
    payload: &[u8],
) -> Result<u64, &'static str> {
    validate_region(region)?;
    if !(region.ptr as usize).is_multiple_of(core::mem::align_of::<SeqlockRegionHeader>()) {
        return Err("region pointer misaligned for seqlock header");
    }
    if region.size <= SEQLOCK_HEADER_BYTES {
        return Err("region too small for seqlock header");
    }
    let slot_count = (region.size - SEQLOCK_HEADER_BYTES) / 8;
    let max_payload = slot_count * 8;
    if payload.len() > max_payload {
        return Err("payload exceeds seqlock region capacity");
    }

    // Compute BLAKE3 digest BEFORE opening the odd-sequence critical section so readers
    // are not blocked while hashing large payloads (`payload` is immutable).
    let digest = blake3::hash(payload);
    let (digest_chunks, _) = digest.as_bytes().as_chunks::<8>();
    let digest_words = [
        u64::from_le_bytes(digest_chunks[0]),
        u64::from_le_bytes(digest_chunks[1]),
        u64::from_le_bytes(digest_chunks[2]),
        u64::from_le_bytes(digest_chunks[3]),
    ];

    // SAFETY: `validate_region` and the `align_of::<SeqlockRegionHeader>()` check
    // guarantee `region.ptr` is non-null and aligned for `SeqlockRegionHeader`, and
    // `region.size > SEQLOCK_HEADER_BYTES` guarantees the header fits inside the mapping.
    let header = unsafe { &*(region.ptr as *const SeqlockRegionHeader) };
    // SAFETY: `SEQLOCK_HEADER_BYTES` is divisible by 8 (64 or 128), so `body_ptr` is
    // 8-byte aligned and covers `slot_count * 8` bytes within the live mapping.
    let body_ptr = unsafe { region.ptr.add(SEQLOCK_HEADER_BYTES) };

    let prev = header.sequence.load(Ordering::Relaxed);
    let odd_seq = if prev & 1 == 1 {
        prev.wrapping_add(2)
    } else {
        prev.wrapping_add(1)
    };
    // Boehm (MSPC 2012) / C++20 [atomics.fences] fence-fence seqlock protocol:
    // 1. Store `odd_seq` (`Relaxed`) followed by `fence(Ordering::Release)` BEFORE any
    //    body/metadata `Relaxed` stores. If any concurrent reader reads a newly written
    //    body/metadata atomic before its matching `fence(Ordering::Acquire)`, then
    //    `fence(Release) --synchronizes-with--> fence(Acquire)`, forcing the reader's
    //    subsequent `seq2 = sequence.load(Relaxed)` to observe `odd_seq` (or newer).
    // 2. Final `sequence.store(even_seq, Ordering::Release)` synchronizes with readers'
    //    initial `seq1 = sequence.load(Ordering::Acquire)`, making all body/metadata stores
    //    happen-before the reader's loads.
    // 3. Every body byte is accessed strictly via aligned 8-byte `AtomicU64` slots (tail
    //    bytes 1..=7 are packed into the next `AtomicU64` slot zero-padded), eliminating
    //    overlapping mixed-size `AtomicU64`/`AtomicU8` Undefined Behavior across frames.
    header.sequence.store(odd_seq, Ordering::Relaxed);
    fence(Ordering::Release);
    header.magic.store(SEQLOCK_MAGIC, Ordering::Relaxed);

    let full_words = payload.len() / 8;
    let word_bytes = full_words * 8;
    let tail_len = payload.len() - word_bytes;
    let needed_slots = full_words + usize::from(tail_len > 0);
    if needed_slots > 0 {
        // SAFETY: `body_ptr` is 8-byte aligned and `needed_slots <= slot_count` because
        // `payload.len() <= slot_count * 8`.
        let body_words =
            unsafe { core::slice::from_raw_parts(body_ptr as *const AtomicU64, needed_slots) };
        let (word_chunks, tail_slice) = payload.as_chunks::<8>();
        for (slot, chunk) in body_words[..full_words].iter().zip(word_chunks.iter()) {
            slot.store(u64::from_ne_bytes(*chunk), Ordering::Relaxed);
        }
        if tail_len > 0 {
            let mut tail_word = [0u8; 8];
            tail_word[..tail_len].copy_from_slice(tail_slice);
            body_words[full_words].store(u64::from_ne_bytes(tail_word), Ordering::Relaxed);
        }
    }
    header
        .payload_len
        .store(payload.len() as u64, Ordering::Relaxed);
    for (word_slot, &word) in header.blake3_words.iter().zip(digest_words.iter()) {
        word_slot.store(word, Ordering::Relaxed);
    }

    let even_seq = odd_seq.wrapping_add(1);
    header.sequence.store(even_seq, Ordering::Release);
    Ok(even_seq)
}

/// Read a consistent, untorn snapshot from a seqlock-protected `SharedMemoryRegion`
/// into a caller-supplied `scratch` buffer using uniform `AtomicU64`-only body loads,
/// reusing scratch capacity across retries and successive calls.
///
/// # Safety
///
/// `region` must point to a live, readable mapping of at least `region.size`
/// bytes aligned to `align_of::<SeqlockRegionHeader>()`.
pub unsafe fn read_seqlock_frame_into(
    region: &SharedMemoryRegion,
    max_retries: usize,
    scratch: &mut Vec<u8>,
) -> Result<u64, &'static str> {
    validate_region(region)?;
    if !(region.ptr as usize).is_multiple_of(core::mem::align_of::<SeqlockRegionHeader>()) {
        return Err("region pointer misaligned for seqlock header");
    }
    if region.size <= SEQLOCK_HEADER_BYTES {
        return Err("region too small for seqlock header");
    }
    let slot_count = (region.size - SEQLOCK_HEADER_BYTES) / 8;
    let max_payload = slot_count * 8;
    let retries = max_retries.max(1);

    // SAFETY: `validate_region` and the `align_of::<SeqlockRegionHeader>()` check
    // verified non-null header alignment and `region.size` covers the header and body.
    let header = unsafe { &*(region.ptr as *const SeqlockRegionHeader) };
    // SAFETY: `SEQLOCK_HEADER_BYTES` is 8-byte aligned and `slot_count * 8` fits within mapping.
    let body_ptr = unsafe { region.ptr.add(SEQLOCK_HEADER_BYTES) };

    for _ in 0..retries {
        let seq1 = header.sequence.load(Ordering::Acquire);
        if seq1 == 0 || (seq1 & 1) == 1 {
            std::hint::spin_loop();
            continue;
        }
        if header.magic.load(Ordering::Relaxed) != SEQLOCK_MAGIC {
            return Err("uninitialized seqlock magic");
        }
        let len = header.payload_len.load(Ordering::Relaxed) as usize;
        if len > max_payload {
            std::hint::spin_loop();
            continue;
        }
        scratch.resize(len, 0);
        let full_words = len / 8;
        let word_bytes = full_words * 8;
        let tail_len = len - word_bytes;
        let needed_slots = full_words + usize::from(tail_len > 0);
        if needed_slots > 0 {
            // SAFETY: `body_ptr` is 8-byte aligned and `needed_slots <= slot_count` because
            // `len <= max_payload == slot_count * 8`.
            let body_words =
                unsafe { core::slice::from_raw_parts(body_ptr as *const AtomicU64, needed_slots) };
            let (dst_chunks, dst_tail) = scratch[..len].as_chunks_mut::<8>();
            for (dst_chunk, slot) in dst_chunks.iter_mut().zip(body_words[..full_words].iter()) {
                *dst_chunk = slot.load(Ordering::Relaxed).to_ne_bytes();
            }
            if tail_len > 0 {
                let tail_word = body_words[full_words].load(Ordering::Relaxed).to_ne_bytes();
                dst_tail.copy_from_slice(&tail_word[..tail_len]);
            }
        }
        let mut expected_digest = [0u8; 32];
        let (digest_chunks, _) = expected_digest.as_chunks_mut::<8>();
        for (dst, word_slot) in digest_chunks.iter_mut().zip(header.blake3_words.iter()) {
            *dst = word_slot.load(Ordering::Relaxed).to_le_bytes();
        }
        // Pairs with writer's `fence(Ordering::Release)` per C++20 [atomics.fences];
        // orders all payload/metadata Relaxed loads above strictly before `seq2` without
        // needing a redundant post-`seq2` Acquire barrier on weakly ordered targets.
        fence(Ordering::Acquire);
        let seq2 = header.sequence.load(Ordering::Relaxed);
        if seq1 != seq2 {
            std::hint::spin_loop();
            continue;
        }
        if blake3::hash(&scratch[..len]).as_bytes() != &expected_digest {
            return Err("seqlock frame blake3 mismatch");
        }
        return Ok(seq2);
    }
    Err("seqlock read contention budget exhausted")
}

/// Read a consistent, untorn snapshot from a seqlock-protected `SharedMemoryRegion`,
/// verifying both sequence stability and the embedded BLAKE3 integrity tag.
///
/// # Safety
///
/// `region` must point to a live, readable mapping of at least `region.size`
/// bytes aligned to `align_of::<SeqlockRegionHeader>()`.
pub unsafe fn read_seqlock_frame(
    region: &SharedMemoryRegion,
    max_retries: usize,
) -> Result<(u64, Vec<u8>), &'static str> {
    let mut scratch = Vec::new();
    // SAFETY: Caller upholds identical `region` validity contract.
    let seq = unsafe { read_seqlock_frame_into(region, max_retries, &mut scratch)? };
    Ok((seq, scratch))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C, align(128))]
    struct Aligned128([u8; 512]);

    #[test]
    fn seqlock_header_matches_architecture_cache_line() {
        let expected = if cfg!(target_arch = "aarch64") {
            128
        } else {
            64
        };
        assert_eq!(core::mem::size_of::<SeqlockRegionHeader>(), expected);
        assert_eq!(core::mem::align_of::<SeqlockRegionHeader>(), expected);
        assert_eq!(SEQLOCK_HEADER_BYTES, expected);
    }

    #[test]
    fn validate_region_accepts_64_and_128_alignment_and_rejects_others() {
        let mut buf = Aligned128([0u8; 512]);
        let r64 = SharedMemoryRegion {
            ptr: buf.0.as_mut_ptr(),
            size: buf.0.len(),
            alignment: 64,
        };
        let r128 = SharedMemoryRegion {
            ptr: buf.0.as_mut_ptr(),
            size: buf.0.len(),
            alignment: 128,
        };
        let r32 = SharedMemoryRegion {
            ptr: buf.0.as_mut_ptr(),
            size: buf.0.len(),
            alignment: 32,
        };
        assert!(validate_region(&r64).is_ok());
        assert!(validate_region(&r128).is_ok());
        assert!(region_is_cache_line_aligned(&r64));
        assert!(region_is_cache_line_aligned(&r128));
        assert!(validate_region(&r32).is_err());
    }

    #[test]
    fn seqlock_word_chunks_tail_bytes_and_scratch_reuse_roundtrip() {
        let mut buf = Aligned128([0u8; 512]);
        let region = SharedMemoryRegion {
            ptr: buf.0.as_mut_ptr(),
            size: buf.0.len(),
            alignment: 128,
        };
        let mut scratch = Vec::with_capacity(256);
        let original_ptr = scratch.as_ptr();
        for len in [0usize, 1, 7, 8, 9, 15, 16, 63, 64, 131] {
            let payload: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
            let seq_w = unsafe { write_seqlock_frame(&region, &payload) }.expect("write");
            let seq_r =
                unsafe { read_seqlock_frame_into(&region, 4, &mut scratch) }.expect("read_into");
            assert_eq!(seq_w, seq_r);
            assert_eq!(&scratch[..], &payload[..]);
            assert_eq!(
                scratch.as_ptr(),
                original_ptr,
                "scratch reused without realloc"
            );

            let (seq_r2, owned) = unsafe { read_seqlock_frame(&region, 4) }.expect("read");
            assert_eq!(seq_r2, seq_w);
            assert_eq!(owned, payload);
        }
    }

    #[test]
    fn seqlock_concurrent_writer_readers_never_observe_torn_payload() {
        use std::sync::atomic::AtomicBool;

        struct SharedPtr(*mut u8, usize);
        // SAFETY: Single writer + multiple readers communicate strictly via atomic seqlock
        // operations inside `SharedPtr`'s live aligned buffer during `thread::scope`.
        unsafe impl Send for SharedPtr {}
        unsafe impl Sync for SharedPtr {}

        #[repr(C, align(128))]
        struct Aligned4K([u8; 4096]);

        let mut buf = Aligned4K([0u8; 4096]);
        let shared = SharedPtr(buf.0.as_mut_ptr(), buf.0.len());
        let done = AtomicBool::new(false);

        // Publish initial valid frame so readers can begin immediately.
        let init_region = SharedMemoryRegion {
            ptr: shared.0,
            size: shared.1,
            alignment: 128,
        };
        unsafe { write_seqlock_frame(&init_region, &[0u8; 64]) }.expect("initial frame");

        std::thread::scope(|s| {
            let shared_ref = &shared;
            let done_ref = &done;
            for _ in 0..2 {
                s.spawn(move || {
                    let region = SharedMemoryRegion {
                        ptr: shared_ref.0,
                        size: shared_ref.1,
                        alignment: 128,
                    };
                    let mut scratch = Vec::with_capacity(2048);
                    let mut last_seq = 0u64;
                    let mut observed = 0usize;
                    while !done_ref.load(Ordering::Acquire) || observed < 32 {
                        match unsafe { read_seqlock_frame_into(&region, 1024, &mut scratch) } {
                            Ok(seq) => {
                                assert!(seq >= last_seq, "sequence regressed: {seq} < {last_seq}");
                                last_seq = seq;
                                if let Some(&first) = scratch.first() {
                                    assert!(
                                        scratch.iter().all(|&b| b == first),
                                        "torn payload observed at seq={seq}"
                                    );
                                }
                                observed += 1;
                            }
                            Err("seqlock read contention budget exhausted") => continue,
                            Err(other) => panic!("unexpected seqlock error: {other}"),
                        }
                    }
                });
            }

            let writer_region = SharedMemoryRegion {
                ptr: shared.0,
                size: shared.1,
                alignment: 128,
            };
            let mut payload = vec![0u8; 2048];
            for round in 1u64..=400 {
                let len = 33 + ((round as usize * 97) % 1900);
                let fill = (round & 0xFF) as u8;
                payload[..len].fill(fill);
                unsafe { write_seqlock_frame(&writer_region, &payload[..len]) }.expect("write");
            }
            done.store(true, Ordering::Release);
        });
    }
}
