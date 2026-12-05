#![no_main]

use aegis_nerve::artifact_promotion::{
    PromotionPolicy, build_tri_os_sandbox_profile, validate_relative_artifact_path,
};
use aegis_nerve::security::artifact_sealer::{
    ArtifactPromotionPolicy, SealedArtifactBatch, SealedArtifactRecord, sha256_hex,
};
use aegis_nerve::security::scan_read::{ScanReadOptions, scan_read_beneath_with_options};
use libfuzzer_sys::fuzz_target;
use std::path::Path;

fuzz_target!(|payload: &[u8]| {
    // 1. Pure-Rust FIPS 180-4 SHA-256 determinism & output-format invariant.
    let digest_a = sha256_hex(payload);
    let digest_b = sha256_hex(payload);
    assert_eq!(digest_a, digest_b);
    assert_eq!(digest_a.len(), 64);
    assert!(
        digest_a
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );

    // 2. Deserialization & validation of sealer policies and sealed artifact envelopes.
    if let Ok(policy) = serde_json::from_slice::<PromotionPolicy>(payload) {
        let _ = policy.validate();
    }
    let _ = serde_json::from_slice::<ArtifactPromotionPolicy>(payload);
    let _ = serde_json::from_slice::<SealedArtifactRecord>(payload);
    let _ = serde_json::from_slice::<SealedArtifactBatch>(payload);

    // 3. Adversarial relative-path & SBPL sandbox profile validation (never panics, fails closed).
    if let Ok(text) = std::str::from_utf8(payload) {
        let trimmed = &text[..text.len().min(600)];
        let rel_res = validate_relative_artifact_path(trimmed);
        if trimmed.is_empty()
            || trimmed.starts_with('/')
            || trimmed.contains('\\')
            || trimmed.contains('\0')
            || trimmed.contains(':')
            || trimmed
                .split('/')
                .any(|seg| seg == ".." || seg == "." || seg.starts_with('.'))
        {
            assert!(
                rel_res.is_err(),
                "forbidden relative artifact path must fail closed: {trimmed:?}"
            );
        }

        // Reject SBPL metacharacter smuggling in Tri-OS sandbox profile builders.
        let profile_res = build_tri_os_sandbox_profile(
            Path::new(trimmed),
            Path::new("/opt/toolchain"),
            Path::new("/work/scratch"),
        );
        if trimmed.contains(['"', '\n', '\r', '\0', '(', ')']) {
            assert!(
                profile_res.is_err(),
                "SBPL injection path must fail closed: {trimmed:?}"
            );
        }

        // Exercise scan_read_beneath_with_options path validator fail-closed without touching live FS.
        if trimmed.contains("..")
            || trimmed.starts_with('/')
            || trimmed.contains(':')
            || trimmed.contains('\0')
        {
            let scan_res = scan_read_beneath_with_options(
                Path::new("nonexistent-aegis-fuzz-root"),
                Path::new(trimmed),
                ScanReadOptions::strict(4096),
            );
            assert!(scan_res.is_err());
        }
    }
});
