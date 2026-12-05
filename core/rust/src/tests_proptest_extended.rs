//! Extended adversarial & invariant property tests for security-critical Rust modules
//! (`shm`, `ipc`, `bridge_mmap`, `mvcc`, `policy`, `goal_intake`, `replay`, `resource`,
//! `artifact_promotion`, `security::artifact_sealer`, and `security::scan_read`).

use std::path::Path;
use std::sync::Arc;

use arrow::array::{Int32Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use proptest::prelude::*;

use crate::artifact_promotion::{build_tri_os_sandbox_profile, validate_relative_artifact_path};
use crate::bridge_mmap::{MMAP_BRIDGE_HEADER_BYTES, MmapBridgeHeader};
use crate::goal_intake::{
    GoalIntakeError, GoalIntakePacket, GoalIntakeProof, normalized_goal_hash,
};
use crate::ipc::{
    MpmcFrameRing, message_to_zero_copy, validate_default_zero_copy, zero_copy_to_message,
};
use crate::message::MessageFrame;
use crate::mvcc::{AgentFileDelta, MvccStore, WorktreeMvccOverlay};
use crate::policy::{
    CapabilityClass, DeterministicPolicyKernel, EvidenceContract, PolicyDecision, PolicyFacts,
    RiskClass, SideEffectClass, StagingEvidenceKind, TypedToolIR,
};
use crate::replay::{RunEvent, RunEventLedger};
use crate::resource::{
    AdmissionController, AdmissionDecision, CpuRequest, Deadline, GrantedResources, IoRequest,
    MemoryRequest, Priority, RESOURCE_CONTRACT_SCHEMA_V1, ResourceLeaseToken, ResourceRequest,
    SideEffectClass as ResourceSideEffectClass, WorkKind,
};
use crate::security::artifact_sealer::sha256_hex;
use crate::security::scan_read::{ScanReadOptions, scan_read_beneath_with_options};
use crate::shm::{
    SEQLOCK_HEADER_BYTES, SharedMemoryRegion, read_seqlock_frame, read_seqlock_frame_into,
    write_seqlock_frame,
};

#[repr(C, align(128))]
struct Aligned512([u8; 512]);

fn make_arrow_batch(seed: i32) -> RecordBatch {
    let schema = Arc::new(Schema::new(vec![
        Field::new("id", DataType::Int32, false),
        Field::new("label", DataType::Utf8, false),
    ]));
    let id_array = Int32Array::from(vec![seed, seed.wrapping_add(1)]);
    let label_array = StringArray::from(vec!["aegis", "mvcc"]);
    RecordBatch::try_new(schema, vec![Arc::new(id_array), Arc::new(label_array)])
        .expect("static Arrow RecordBatch construction")
}

fn nonzero_hash(mut h: [u8; 32]) -> [u8; 32] {
    if h.iter().all(|&b| b == 0) {
        h[0] = 1;
    }
    h
}

proptest! {
    #[test]
    fn proptest_shm_seqlock_roundtrip_tail_alignment_and_tamper_detection(
        payload in proptest::collection::vec(any::<u8>(), 0..=384),
        alignment_pick in any::<bool>(),
    ) {
        let mut buf = Aligned512([0u8; 512]);
        let alignment = if alignment_pick { 128 } else { 64 };
        let region = SharedMemoryRegion {
            ptr: buf.0.as_mut_ptr(),
            size: buf.0.len(),
            alignment,
        };
        let max_payload = ((buf.0.len() - SEQLOCK_HEADER_BYTES) / 8) * 8;
        let bounded = &payload[..payload.len().min(max_payload)];
        let mut scratch = Vec::with_capacity(512);
        let orig_ptr = scratch.as_ptr();

        // SAFETY: `region` points to live 128B-aligned stack buffer `buf.0`, single writer.
        let seq_w = unsafe { write_seqlock_frame(&region, bounded) }
            .expect("bounded seqlock write must succeed");
        prop_assert_eq!(seq_w & 1, 0);

        // SAFETY: `region` holds published frame inside live `buf.0`.
        let seq_r = unsafe { read_seqlock_frame_into(&region, 4, &mut scratch) }
            .expect("seqlock read_into must succeed");
        prop_assert_eq!(seq_r, seq_w);
        prop_assert_eq!(scratch.as_slice(), bounded);
        prop_assert_eq!(scratch.as_ptr(), orig_ptr);

        // SAFETY: `region` holds published frame inside live `buf.0`.
        let (seq_r2, owned) = unsafe { read_seqlock_frame(&region, 4) }
            .expect("seqlock read must succeed");
        prop_assert_eq!(seq_r2, seq_w);
        prop_assert_eq!(owned.as_slice(), bounded);

        // Oversized payload must fail closed without panicking.
        let oversized = vec![0xAAu8; max_payload + 1];
        // SAFETY: `region` is valid; size check rejects before any body write.
        let oversized_res = unsafe { write_seqlock_frame(&region, &oversized) };
        prop_assert!(oversized_res.is_err());

        // Single-byte payload corruption must fail BLAKE3 verification.
        if !bounded.is_empty() {
            buf.0[SEQLOCK_HEADER_BYTES] ^= 0x01;
            let tampered_region = SharedMemoryRegion {
                ptr: buf.0.as_mut_ptr(),
                size: buf.0.len(),
                alignment,
            };
            // SAFETY: Fresh pointer derived after slice mutation (Miri Stacked Borrows clean).
            let tampered_res = unsafe { read_seqlock_frame(&tampered_region, 2) };
            prop_assert!(tampered_res.is_err());
        }
    }

    #[test]
    fn proptest_ipc_mpmc_ring_fifo_and_zero_copy_roundtrip(
        payloads in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..=64), 1..=32),
        requested_cap in 2usize..=32,
    ) {
        let ring = MpmcFrameRing::with_capacity(requested_cap).expect("ring capacity");
        prop_assert!(ring.capacity().is_power_of_two());
        prop_assert!(ring.capacity() >= requested_cap);

        let mut sent_ids = Vec::new();
        for (idx, body) in payloads.iter().enumerate() {
            let msg_id = (idx as u128) + 1;
            let sess_id = (idx as u128) + 100;
            let frame = MessageFrame::with_identity(msg_id, sess_id, body.clone());

            let zc = message_to_zero_copy(&frame).expect("valid message_to_zero_copy");
            prop_assert_eq!(validate_default_zero_copy(&zc), Ok(()));
            // SAFETY: `frame` owns `body` and remains alive and immutable for this call.
            let roundtrip = unsafe { zero_copy_to_message(&zc) }.expect("zero_copy_to_message");
            prop_assert_eq!(&roundtrip.payload, body);

            if ring.try_send(frame).is_ok() {
                sent_ids.push((msg_id, body.clone()));
            } else {
                prop_assert_eq!(sent_ids.len(), ring.capacity());
            }
        }

        for (expected_id, expected_body) in sent_ids {
            let received = ring.try_recv().expect("FIFO frame must exist");
            prop_assert_eq!(received.header.message_id, expected_id);
            prop_assert_eq!(received.payload, expected_body);
        }
        prop_assert!(ring.try_recv().is_none());
        prop_assert!(ring.is_empty());
    }

    #[test]
    fn proptest_bridge_mmap_header_roundtrip_and_arbitrary_bytes_panic_free(
        message_id in 1u128..=u128::MAX,
        session_id in 1u128..=u128::MAX,
        payload in proptest::collection::vec(any::<u8>(), 1..=256),
        raw_fuzz in proptest::collection::vec(any::<u8>(), 0..=256),
        mapped_len in 0usize..=4096,
    ) {
        let header = MmapBridgeHeader::new(message_id, session_id, &payload)
            .expect("valid MmapBridgeHeader");
        let encoded = header.encode();
        let decoded = MmapBridgeHeader::decode(&encoded).expect("header decode");
        prop_assert_eq!(&decoded, &header);

        let exact_mapped = MMAP_BRIDGE_HEADER_BYTES + payload.len();
        prop_assert!(decoded.validate_metadata(exact_mapped).is_ok());
        prop_assert!(decoded.validate_metadata(exact_mapped - 1).is_err());

        // Arbitrary byte stream must never panic and any valid range must stay within bounds.
        if let Ok(arb) = MmapBridgeHeader::decode(&raw_fuzz) {
            if let Ok(range) = arb.payload_range(mapped_len) {
                prop_assert!(range.start >= MMAP_BRIDGE_HEADER_BYTES);
                prop_assert!(range.end <= mapped_len);
                prop_assert!(range.start <= range.end);
            }
        }
    }

    #[test]
    fn proptest_mvcc_pin_retention_and_overlay_write_write_conflict(
        version_count in 2usize..=16,
        pin_idx in 0usize..=15,
        conflict_path in "shared/[a-z][a-z0-9_]{1,16}\\.rs",
        disjoint_path in "other/[a-z][a-z0-9_]{1,16}\\.rs",
    ) {
        let store = Arc::new(MvccStore::new());
        let mut versions = Vec::with_capacity(version_count);
        for i in 0..version_count {
            versions.push(store.append_version(make_arrow_batch(i as i32)));
        }
        let pinned_ver = versions[pin_idx % versions.len()];
        let pin = store.read_pinned_snapshot(pinned_ver).expect("pinned snapshot");
        prop_assert_eq!(store.min_pinned_version(), Some(pinned_ver));

        // Pruning past the latest version must preserve pinned_ver and newer versions.
        let latest = *versions.last().expect("non-empty versions");
        let _ = store.prune_unpinned_before(latest + 1);
        prop_assert!(store.read_snapshot(pinned_ver).is_some());
        for &v in &versions {
            if v < pinned_ver {
                prop_assert!(store.read_snapshot(v).is_none());
            } else {
                prop_assert!(store.read_snapshot(v).is_some());
            }
        }
        drop(pin);
        prop_assert!(store.min_pinned_version().is_none());

        // Optimistic write-write conflict detection on WorktreeMvccOverlay.
        let overlay = WorktreeMvccOverlay::new(Arc::clone(&store));
        let _ = overlay.fork_branch("agent-a").expect("fork a");
        let _ = overlay.fork_branch("agent-b").expect("fork b");
        let _ = overlay.fork_branch("agent-c").expect("fork c");

        let delta_a = AgentFileDelta {
            relative_path: conflict_path.clone(),
            content_blake3: [0x11; 32],
        };
        let delta_b = AgentFileDelta {
            relative_path: conflict_path,
            content_blake3: [0x22; 32],
        };
        let delta_c = AgentFileDelta {
            relative_path: disjoint_path,
            content_blake3: [0x33; 32],
        };

        overlay.stage_delta("agent-a", &[delta_a], make_arrow_batch(10)).expect("stage a");
        overlay.stage_delta("agent-b", &[delta_b], make_arrow_batch(20)).expect("stage b");
        overlay.stage_delta("agent-c", &[delta_c], make_arrow_batch(30)).expect("stage c");

        prop_assert!(overlay.commit_branch("agent-a").is_ok());
        prop_assert_eq!(
            overlay.commit_branch("agent-b"),
            Err("mvcc write-write path conflict detected")
        );
        prop_assert!(overlay.commit_branch("agent-c").is_ok());
    }

    #[test]
    fn proptest_policy_datalog_determinism_and_r4_never_allows_unverified(
        cap_idx in 0u8..9,
        se_idx in 0u8..6,
        risk_idx in 0u8..5,
        stage_kind_idx in 0u8..6,
        has_approval in any::<bool>(),
        has_staging in any::<bool>(),
        has_hitl in any::<bool>(),
        h1 in any::<[u8; 32]>(),
        h2 in any::<[u8; 32]>(),
    ) {
        let capability = match cap_idx {
            0 => CapabilityClass::LocalRead,
            1 => CapabilityClass::LocalWrite,
            2 => CapabilityClass::ExternalRead,
            3 => CapabilityClass::ExternalWrite,
            4 => CapabilityClass::Browser,
            5 => CapabilityClass::Computer,
            6 => CapabilityClass::Inference,
            7 => CapabilityClass::Retrieval,
            _ => CapabilityClass::FinancialLegal,
        };
        let side_effect = match se_idx {
            0 => SideEffectClass::None,
            1 => SideEffectClass::LocalReversible,
            2 => SideEffectClass::ExternalRead,
            3 => SideEffectClass::ExternalWrite,
            4 => SideEffectClass::Destructive,
            _ => SideEffectClass::FinancialLegal,
        };
        let risk = match risk_idx {
            0 => RiskClass::R0,
            1 => RiskClass::R1,
            2 => RiskClass::R2,
            3 => RiskClass::R3,
            _ => RiskClass::R4,
        };
        let stage_kind = match stage_kind_idx {
            0 => StagingEvidenceKind::SandboxExecution,
            1 => StagingEvidenceKind::TestnetExecution,
            2 => StagingEvidenceKind::IsolatedSnapshotExecution,
            3 => StagingEvidenceKind::IsolatedBrowserSession,
            4 => StagingEvidenceKind::LlmGeneratedText,
            _ => StagingEvidenceKind::MockLog,
        };

        let contract = if risk == RiskClass::R4 {
            EvidenceContract::r4_staged()
        } else if risk == RiskClass::R3 {
            EvidenceContract {
                requires_physical_witness: true,
                requires_approval: true,
                requires_staging: false,
                expected_artifact_hash: None,
            }
        } else {
            EvidenceContract::physical()
        };

        let ir = TypedToolIR::new(
            1,
            2,
            capability,
            side_effect,
            nonzero_hash(h1),
            risk,
            nonzero_hash(h2),
            nonzero_hash(h1),
            contract,
            Some(nonzero_hash(h2)),
        );
        let facts = if has_staging {
            PolicyFacts::with_staging_evidence(nonzero_hash(h1), has_approval, nonzero_hash(h2), stage_kind)
        } else if has_hitl {
            PolicyFacts::with_hitl_signature(nonzero_hash(h1), has_approval, nonzero_hash(h2))
        } else {
            PolicyFacts::new(nonzero_hash(h1), has_approval, false, false)
        };

        let kernel = DeterministicPolicyKernel;
        let (t1, c1) = kernel.evaluate_with_datalog(&ir, &facts);
        let (t2, c2) = kernel.evaluate_with_datalog(&ir, &facts);
        prop_assert_eq!(&t1, &t2);
        prop_assert_eq!(&c1, &c2);
        prop_assert!(c1.is_valid_for(&ir, &facts));
        prop_assert!(t1.binds_datalog_closure(&c1));

        if !ir.is_valid() || !facts.is_valid() {
            prop_assert_eq!(t1.decision, PolicyDecision::HardBlock);
        }
        // Non-physical staging evidence (LLM text or mock log) must NEVER allow R4.
        if risk == RiskClass::R4 && !has_hitl && (!has_staging || !stage_kind.is_physical()) {
            prop_assert_ne!(t1.decision, PolicyDecision::Allow);
        }
    }

    #[test]
    fn proptest_goal_intake_normalization_invariance_and_destructive_r4(
        word_a in "[a-zA-Z]{2,12}",
        word_b in "[a-zA-Z]{2,12}",
        spaces in "[ \\t\\n]{1,4}",
        destructive in prop::sample::select(vec!["delete", "destroy", "wipe", "drop table", "wire payment"]),
    ) {
        let base_goal = format!("{word_a} {word_b}");
        let padded_goal = format!("  {word_a}{spaces}{word_b}  ");
        let h_base = normalized_goal_hash(&base_goal).expect("valid base goal");
        let h_padded = normalized_goal_hash(&padded_goal).expect("valid padded goal");
        prop_assert_eq!(h_base, h_padded);

        let op_hash = [0x11; 32];
        let raw_hash = [0x22; 32];
        let pol_hash = [0x33; 32];
        let pkt_a = GoalIntakePacket::from_goal_text(1, op_hash, raw_hash, pol_hash, &base_goal)
            .expect("packet a");
        let pkt_b = GoalIntakePacket::from_goal_text(1, op_hash, raw_hash, pol_hash, &padded_goal)
            .expect("packet b");
        prop_assert_eq!(pkt_a.goal_id, pkt_b.goal_id);
        prop_assert_eq!(pkt_a.classified_risk, pkt_b.classified_risk);

        // Whitespace-only input must fail closed.
        prop_assert_eq!(
            GoalIntakePacket::from_goal_text(1, op_hash, raw_hash, pol_hash, &spaces),
            Err(GoalIntakeError::InvalidInput)
        );

        // Destructive/financial goals must classify as R4 and yield a valid GoalIntakeProof.
        let risky_goal = format!("{destructive} {word_a}");
        let proof = GoalIntakeProof::from_goal_text(1, op_hash, raw_hash, pol_hash, &risky_goal, 1, None)
            .expect("risky goal proof");
        prop_assert!(proof.is_valid());
        prop_assert_eq!(proof.packet.classified_risk, RiskClass::R4);
    }

    #[test]
    fn proptest_artifact_sealer_path_rejection_sbpl_and_sha256_integrity(
        prefix in "[a-z0-9]{1,8}",
        suffix in "[a-z0-9]{1,8}",
        data in proptest::collection::vec(any::<u8>(), 1..=256),
        flip_pos in any::<usize>(),
    ) {
        // Adversarial traversal, ADS, absolute, reserved device, and trailing dot/space must fail closed.
        let forbidden_paths = [
            format!("../{prefix}/{suffix}.txt"),
            format!("{prefix}/../{suffix}.txt"),
            format!("/{prefix}/{suffix}.txt"),
            format!("{prefix}\\{suffix}.txt"),
            format!("{prefix}:{suffix}"),
            format!("{prefix}/{suffix}.txt."),
            format!("{prefix}/{suffix}.txt "),
            format!("{prefix}/CON.txt"),
            format!("{prefix}/NUL"),
            format!("{prefix}/COM1.log"),
            format!("{prefix}/LPT9"),
            format!(".{prefix}/{suffix}.txt"),
        ];
        for bad in &forbidden_paths {
            prop_assert!(validate_relative_artifact_path(bad).is_err(), "accepted bad path: {bad}");
            prop_assert!(
                scan_read_beneath_with_options(
                    Path::new("nonexistent-proptest-root"),
                    Path::new(bad),
                    ScanReadOptions::strict(4096),
                )
                .is_err()
            );
        }

        // SBPL injection characters must fail closed.
        let injected_sbpl = format!("/work/{prefix}\")(allow default)\"/{suffix}");
        prop_assert!(
            build_tri_os_sandbox_profile(
                Path::new(&injected_sbpl),
                Path::new("/opt/rust"),
                Path::new("/work/scratch"),
            )
            .is_err()
        );

        // SHA-256 avalanche check: flipping any single bit changes digest.
        let h_orig = sha256_hex(&data);
        prop_assert_eq!(h_orig.len(), 64);
        let mut mutated = data.clone();
        let idx = flip_pos % mutated.len();
        mutated[idx] ^= 0x80;
        let h_mut = sha256_hex(&mutated);
        prop_assert_ne!(h_orig, h_mut);
    }

    #[test]
    fn proptest_replay_run_event_hash_chain_detects_single_byte_tamper(
        event_hashes in proptest::collection::vec(any::<[u8; 32]>(), 1..=16),
        tamper_idx in any::<usize>(),
    ) {
        let run_id = 77u128;
        let proof = GoalIntakeProof::from_goal_text(
            1,
            [0x11; 32],
            [0x22; 32],
            [0x33; 32],
            "inspect replay chain",
            1,
            None,
        )
        .expect("valid goal intake proof");
        let intake_ev = RunEvent::goal_intake_recorded(1, run_id, &proof, [0u8; 32]);
        prop_assert!(intake_ev.is_valid());
        let mut prev = intake_ev.event_hash;
        let mut events = Vec::with_capacity(event_hashes.len() + 1);
        events.push(intake_ev);
        for (idx, raw_h) in event_hashes.iter().enumerate() {
            let h = nonzero_hash(*raw_h);
            let ev = RunEvent::checkpoint_sealed((idx as u64) + 2, run_id, (idx as u128) + 2, h, prev);
            prop_assert!(ev.is_valid());
            prev = ev.event_hash;
            events.push(ev);
        }
        let ledger = RunEventLedger::from_events(run_id, events.clone()).expect("valid ledger");
        prop_assert!(ledger.verify_hash_chain());

        let mut tampered = events;
        let idx = tamper_idx % tampered.len();
        tampered[idx].primary_hash[0] ^= 0x01;
        prop_assert!(!tampered[idx].is_valid());
        prop_assert!(RunEventLedger::from_events(run_id, tampered).is_err());
    }

    #[test]
    fn proptest_resource_admission_conservation_and_token_fencing(
        requests in proptest::collection::vec((1u32..=4, 1u64..=8, 0u8..=3), 1..=24),
    ) {
        let queue_limit = 6usize;
        let cap = GrantedResources {
            cpu_threads: 8,
            host_memory_bytes: 16 * 1024 * 1024,
            accelerator_memory_bytes: 0,
            io_in_flight: 8,
            process_limit: 8,
            thread_limit: 16,
            fd_limit: 2048,
        };
        let mut ctrl = AdmissionController::new(cap, queue_limit);
        let mut tokens: Vec<ResourceLeaseToken> = Vec::new();

        for (idx, (threads, mem_mb, prio_idx)) in requests.into_iter().enumerate() {
            let priority = match prio_idx {
                0 => Priority::Background,
                1 => Priority::Normal,
                2 => Priority::Foreground,
                _ => Priority::Critical,
            };
            let req = ResourceRequest {
                schema: RESOURCE_CONTRACT_SCHEMA_V1.to_string(),
                task_id: (idx as u128) + 1,
                attempt_id: 1,
                work_kind: WorkKind::NativeTask,
                cpu: CpuRequest {
                    min_threads: 1,
                    max_threads: threads,
                },
                host_memory: MemoryRequest {
                    bytes: mem_mb * 1024 * 1024,
                },
                accelerator: None,
                accelerator_memory: None,
                io: IoRequest { max_in_flight: 1 },
                process_limit: Some(1),
                thread_limit: Some(threads),
                fd_limit: Some(64),
                api_budget: None,
                token_budget: None,
                deadline: Deadline { deadline_ms: None },
                priority,
                side_effect_class: ResourceSideEffectClass::ReadOnly,
            };
            if let AdmissionDecision::Admitted(lease) = ctrl.admit(req, 1_000) {
                tokens.push(ResourceLeaseToken::from_lease(&lease));
            }
            let used = ctrl.used();
            prop_assert!(used.cpu_threads <= cap.cpu_threads);
            prop_assert!(used.host_memory_bytes <= cap.host_memory_bytes);
            prop_assert!(used.process_limit <= cap.process_limit);
            prop_assert!(ctrl.queued() <= queue_limit);
        }

        for tok in tokens {
            let forged = ResourceLeaseToken {
                generation: tok.generation.wrapping_add(1),
                ..tok.clone()
            };
            prop_assert!(ctrl.release_fenced(&forged).is_err());
            prop_assert!(ctrl.release_fenced(&tok).is_ok());
            prop_assert!(ctrl.release_fenced(&tok).is_err());
        }
        prop_assert_eq!(ctrl.active_leases(), 0);
        prop_assert_eq!(ctrl.used().cpu_threads, 0);
        prop_assert_eq!(ctrl.used().host_memory_bytes, 0);
    }
}
