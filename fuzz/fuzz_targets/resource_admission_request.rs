#![no_main]

use aegis_nerve::placement::{
    CooperativeReservation, PlacementBinding, PlacementCapability, PlacementTransferPath,
};
use aegis_nerve::resource::{
    AdmissionController, AdmissionDecision, CooperativeAdmissionLedger,
    CooperativeAdmissionRequest, CpuRequest, Deadline, ExecutionLane, ExecutionLaneRegistry,
    GrantedResources, HardwareProfile, IoRequest, MemoryRequest, PlacementResourceRequest,
    Priority, RESOURCE_CONTRACT_SCHEMA_V1, ResourceLeaseToken, ResourceRequest,
    ResourceUsageSample, SideEffectClass, WorkKind,
};
use libfuzzer_sys::fuzz_target;
use std::collections::BTreeMap;

fn assert_capacity_invariant(ctrl: &AdmissionController, queue_limit: usize) {
    let cap = ctrl.capacity();
    let used = ctrl.used();
    assert!(used.cpu_threads <= cap.cpu_threads);
    assert!(used.host_memory_bytes <= cap.host_memory_bytes);
    assert!(used.accelerator_memory_bytes <= cap.accelerator_memory_bytes);
    assert!(used.io_in_flight <= cap.io_in_flight);
    assert!(used.process_limit <= cap.process_limit);
    assert!(used.thread_limit <= cap.thread_limit);
    assert!(used.fd_limit <= cap.fd_limit);
    assert!(ctrl.queued() <= queue_limit);
}

fuzz_target!(|payload: &[u8]| {
    // 1. Arbitrary JSON deserialization & fail-closed validation across all admission envelopes.
    if let Ok(req) = serde_json::from_slice::<ResourceRequest>(payload) {
        let _ = req.validate(1_000);
    }
    if let Ok(preq) = serde_json::from_slice::<PlacementResourceRequest>(payload) {
        let _ = preq.validate(1_000);
    }
    if let Ok(creq) = serde_json::from_slice::<CooperativeAdmissionRequest>(payload) {
        let _ = creq.validate();
        let mut cap = CooperativeReservation::default();
        cap.executor_queue_slots.insert("cpu".to_string(), 4);
        cap.executor_memory_bytes
            .insert("cpu".to_string(), 1024 * 1024);
        cap.data_tier_bytes.insert("host".to_string(), 1024 * 1024);
        if let Ok(mut ledger) = CooperativeAdmissionLedger::new(cap) {
            if let Ok(decision) = ledger.admit(creq, 1_000) {
                match decision {
                    aegis_nerve::resource::CooperativeAdmissionDecision::Admitted(lease)
                    | aegis_nerve::resource::CooperativeAdmissionDecision::AlreadyAdmitted(lease) =>
                    {
                        let _ = ledger.release(&lease);
                    }
                }
            }
        }
    }
    if let Ok(cap) = serde_json::from_slice::<PlacementCapability>(payload) {
        let _ = cap.transfer_paths.len();
    }
    if let Ok(path) = serde_json::from_slice::<PlacementTransferPath>(payload) {
        let _ = path.validate();
    }
    if let Ok(binding) = serde_json::from_slice::<PlacementBinding>(payload) {
        let _ = binding.validate();
    }
    let _ = serde_json::from_slice::<ResourceLeaseToken>(payload);
    let _ = serde_json::from_slice::<ResourceUsageSample>(payload);

    // 2. Stateful AdmissionController conservation & lease-fencing fuzzing.
    let queue_limit = 8usize;
    let capacity = GrantedResources {
        cpu_threads: 8,
        host_memory_bytes: 1024 * 1024 * 1024,
        accelerator_memory_bytes: 0,
        io_in_flight: 8,
        process_limit: 8,
        thread_limit: 16,
        fd_limit: 2048,
    };
    let mut ctrl = AdmissionController::new(capacity, queue_limit);
    let mut active_tokens: Vec<ResourceLeaseToken> = Vec::new();
    let mut next_task: u128 = 1;
    let mut now_ms: u64 = 1_000;

    for chunk in payload.chunks(4).take(48) {
        let op = chunk[0] % 6;
        let b1 = chunk.get(1).copied().unwrap_or(1);
        let b2 = chunk.get(2).copied().unwrap_or(1);
        let b3 = chunk.get(3).copied().unwrap_or(0);
        now_ms = now_ms.saturating_add(u64::from(b3 % 50));

        match op {
            0 | 1 => {
                let task_id = next_task;
                next_task = next_task.saturating_add(1);
                let threads = u32::from(b1 % 6);
                let mem_mb = u64::from(b2 % 16) * 64 * 1024 * 1024;
                let priority = match b3 % 4 {
                    0 => Priority::Background,
                    1 => Priority::Normal,
                    2 => Priority::Foreground,
                    _ => Priority::Critical,
                };
                let req = ResourceRequest {
                    schema: RESOURCE_CONTRACT_SCHEMA_V1.to_string(),
                    task_id,
                    attempt_id: 1,
                    work_kind: WorkKind::NativeTask,
                    cpu: CpuRequest {
                        min_threads: threads.min(4),
                        max_threads: threads,
                    },
                    host_memory: MemoryRequest { bytes: mem_mb },
                    accelerator: None,
                    accelerator_memory: None,
                    io: IoRequest {
                        max_in_flight: u32::from(b1 % 4).max(1),
                    },
                    process_limit: Some(u32::from(b2 % 3)),
                    thread_limit: None,
                    fd_limit: None,
                    api_budget: None,
                    token_budget: None,
                    deadline: Deadline {
                        deadline_ms: if b3 & 1 == 0 {
                            Some(now_ms.saturating_add(u64::from(b2) * 10))
                        } else {
                            None
                        },
                    },
                    priority,
                    side_effect_class: SideEffectClass::ReadOnly,
                };
                if let AdmissionDecision::Admitted(lease) = ctrl.admit(req, now_ms) {
                    active_tokens.push(ResourceLeaseToken::from_lease(&lease));
                }
            }
            2 => {
                if !active_tokens.is_empty() {
                    let idx = usize::from(b1) % active_tokens.len();
                    let tok = active_tokens.swap_remove(idx);
                    assert!(ctrl.release_fenced(&tok).is_ok());
                    // Re-releasing a released token must always fail closed.
                    assert!(ctrl.release_fenced(&tok).is_err());
                }
            }
            3 => {
                if let Some(tok) = active_tokens.first() {
                    let forged = ResourceLeaseToken {
                        generation: tok.generation.wrapping_add(1),
                        ..tok.clone()
                    };
                    assert!(ctrl.release_fenced(&forged).is_err());
                }
            }
            4 => {
                let _ = ctrl.pop_queued();
            }
            _ => {
                let expired = ctrl.expired_tokens(now_ms);
                for tok in expired {
                    if ctrl.release_fenced(&tok).is_ok() {
                        active_tokens.retain(|t| t.lease_id != tok.lease_id);
                    }
                }
            }
        }
        assert_capacity_invariant(&ctrl, queue_limit);
    }

    for tok in active_tokens {
        let _ = ctrl.release_fenced(&tok);
    }
    assert_eq!(ctrl.active_leases(), 0);
    assert_eq!(ctrl.used().cpu_threads, 0);
    assert_eq!(ctrl.used().host_memory_bytes, 0);

    // 3. Exercise ExecutionLaneRegistry bounded acquire/release invariants.
    let profile = HardwareProfile::probe();
    let mut lanes = ExecutionLaneRegistry::for_profile(&profile);
    let mut acquired: BTreeMap<ExecutionLane, u32> = BTreeMap::new();
    for &b in payload.iter().take(32) {
        let lane = match b % 5 {
            0 => ExecutionLane::Io,
            1 => ExecutionLane::Cpu,
            2 => ExecutionLane::PythonCognition,
            3 => ExecutionLane::Accelerator,
            _ => ExecutionLane::Untrusted,
        };
        if (b & 0x80) == 0 {
            if lanes.try_acquire(lane) {
                *acquired.entry(lane).or_insert(0) += 1;
            }
        } else if lanes.release(lane) {
            if let Some(cnt) = acquired.get_mut(&lane) {
                *cnt = cnt.saturating_sub(1);
            }
        }
    }
    for (lane, cnt) in acquired {
        for _ in 0..cnt {
            assert!(lanes.release(lane));
        }
    }
});
