#![no_main]

use aegis_nerve::shm::{
    SEQLOCK_HEADER_BYTES, SharedMemoryRegion, read_seqlock_frame, read_seqlock_frame_into,
    region_capacity, region_is_64_aligned, region_is_cache_line_aligned, validate_region,
    write_seqlock_frame,
};
use libfuzzer_sys::fuzz_target;

#[repr(C, align(128))]
struct Aligned4K([u8; 4096]);

fuzz_target!(|payload: &[u8]| {
    let mut buf = Aligned4K([0u8; 4096]);
    let alignment = if payload.first().copied().unwrap_or(0) & 1 == 0 {
        128
    } else {
        64
    };

    // 1. Adversarial raw-bytes shm read (simulates hostile peer corrupting header/magic/len/digest).
    let raw_copy_len = payload.len().min(buf.0.len());
    buf.0[..raw_copy_len].copy_from_slice(&payload[..raw_copy_len]);
    let raw_region = SharedMemoryRegion {
        ptr: buf.0.as_mut_ptr(),
        size: buf.0.len(),
        alignment,
    };
    assert!(validate_region(&raw_region).is_ok());
    assert!(region_is_cache_line_aligned(&raw_region));
    let _ = region_is_64_aligned(&raw_region);
    let _ = region_capacity(&raw_region);

    let mut scratch = Vec::with_capacity(256);
    // SAFETY: `raw_region.ptr` was freshly derived from live 128B-aligned `buf.0` after slice copy.
    let _ = unsafe { read_seqlock_frame_into(&raw_region, 2, &mut scratch) };

    // 2. Valid writer -> reader round-trip + tamper detection invariant.
    buf.0.fill(0);
    let region = SharedMemoryRegion {
        ptr: buf.0.as_mut_ptr(),
        size: buf.0.len(),
        alignment,
    };
    let max_payload = ((buf.0.len() - SEQLOCK_HEADER_BYTES) / 8) * 8;
    let body = &payload[..payload.len().min(max_payload)];
    // SAFETY: Single writer on freshly derived pointer to live 128B-aligned `buf.0`.
    let seq_w = unsafe { write_seqlock_frame(&region, body) }.expect("bounded write must succeed");
    assert_eq!(seq_w & 1, 0, "published sequence must be even");

    // SAFETY: Live readable region holding the published frame.
    let seq_r = unsafe { read_seqlock_frame_into(&region, 4, &mut scratch) }
        .expect("fresh frame read_into must succeed");
    assert_eq!(seq_r, seq_w);
    assert_eq!(scratch.as_slice(), body);

    // SAFETY: Live readable region holding the published frame.
    let (seq_r2, owned) =
        unsafe { read_seqlock_frame(&region, 4) }.expect("fresh frame read must succeed");
    assert_eq!(seq_r2, seq_w);
    assert_eq!(owned.as_slice(), body);

    // Flipping any byte inside the written payload must trigger BLAKE3 integrity rejection.
    if !body.is_empty() {
        let flip_idx = SEQLOCK_HEADER_BYTES + (usize::from(payload[0]) % body.len());
        buf.0[flip_idx] ^= 0xFF;
        let tampered_region = SharedMemoryRegion {
            ptr: buf.0.as_mut_ptr(),
            size: buf.0.len(),
            alignment,
        };
        // SAFETY: Fresh pointer derived after direct slice mutation (Miri Stacked Borrows clean).
        let tampered = unsafe { read_seqlock_frame(&tampered_region, 2) };
        assert!(tampered.is_err(), "tampered payload must fail BLAKE3 check");
    }

    // 3. Invalid region parameter rejection checks (zero size / null ptr / bad alignment).
    let invalid_region = SharedMemoryRegion {
        ptr: core::ptr::null_mut(),
        size: payload.len(),
        alignment: usize::from(payload.get(1).copied().unwrap_or(32)),
    };
    assert!(validate_region(&invalid_region).is_err());
    // SAFETY: `write_seqlock_frame` fails closed on `validate_region` before dereferencing null ptr.
    assert!(unsafe { write_seqlock_frame(&invalid_region, body) }.is_err());
});
