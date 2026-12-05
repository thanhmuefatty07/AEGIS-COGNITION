//! Pillar 7: Scheduler DAG, Open-Loop Overload Fairness, MVCC, Shadow Sealer, FEC & Transport.
//!
//! Covers:
//! - `TaskLedger` DAG scheduling across `100`, `1_000`, `10_000`, `100_000` tasks (scaled by tier).
//! - `AdmissionController` open-loop overload fairness sweeping
//!   `ρ ∈ {0.10, 0.25, 0.50, 0.75, 0.90, 0.95, 1.05}` under BOTH Poisson and 2-state bursty MMPP
//!   arrivals (Critical/Foreground vs Background admission rates, Jain's fairness index, sojourn vs service p99).
//! - `MvccStore` + `WorktreeMvccOverlay` multi-thread (`1, 2, 4, 8` threads) disjoint vs contended conflict scaling.
//! - `AsyncShadowSealer::start_wal_only` throughput & backpressure telemetry.
//! - `aegis-wire-fec`: Reed-Solomon (`rs_erasure_encode_shards`/`rs_erasure_reconstruct_shards`) vs
//!   `FountainBlockCodec` vs RFC 6330 RaptorQ (`encode_raptorq`/`decode_raptorq`) across
//!   `0%, 5%, 10%, 20%, 30%` erasure loss with `GilbertElliottChannel`.
//! - `aegis-transport`: `TransportRouter` + `DtnBundleStore::open_in_memory()` under simulated
//!   RTT/jitter/loss + `WriterPartitioned` fail-closed side-effect safety.

use crate::harness::{
    PillarReportV3, SuiteRunConfig, compare_collected_samples, measure_single_arm,
};
use aegis_bench_datasets::{
    DEFAULT_UTILIZATION_SWEEP, ScaleTier, SplitMix64, generate_mmpp_arrivals_ns,
    generate_poisson_arrivals_ns,
};
use aegis_nerve::hot_engine::{
    AsyncShadowSealer, InMemoryEvidenceArena, ShadowSealAdmission, TrustLevel,
};
use aegis_nerve::mvcc::{AgentFileDelta, MvccStore, WorktreeMvccOverlay};
use aegis_nerve::resource::{
    AdmissionController, AdmissionDecision, GrantedResources, Priority, ResourceRequest, WorkKind,
};
use aegis_nerve::task_ledger::{TaskCard, TaskLedger};
use aegis_transport::{
    AdapterRealizationMode, ClusterPartitionState, DtnBundleStore, IpnEid, LatencyClass,
    PeerEndpoint, RegulatoryProfile, RouteOutcome, SendReceipt, SideEffectClass, TransportAdapter,
    TransportCapabilities, TransportError, TransportFuture, TransportRouter,
};
use aegis_wire_fec::{
    FountainBlockCodec, GilbertElliottChannel, decode_raptorq, encode_raptorq,
    rs_erasure_encode_shards, rs_erasure_reconstruct_shards,
};
use arrow::array::{Int64Array, StringArray};
use arrow::datatypes::{DataType, Field, Schema};
use arrow::record_batch::RecordBatch;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use tempfile::TempDir;

struct SimulatedLossyAdapter {
    id: String,
    caps: TransportCapabilities,
    loss_ppm: u32,
    base_rtt_ms: u64,
    jitter_ms: u64,
    seq: AtomicU64,
}

impl SimulatedLossyAdapter {
    fn new(
        id: &str,
        latency_class: LatencyClass,
        loss_ppm: u32,
        base_rtt_ms: u64,
        jitter_ms: u64,
        tariff: u64,
    ) -> Self {
        Self {
            id: id.to_string(),
            caps: TransportCapabilities {
                transport_class: "simulated_rf_bench".to_string(),
                realization_mode: AdapterRealizationMode::Simulated,
                mtu_bytes: 16_384,
                supports_bidirectional: true,
                supports_l2cap_coc: false,
                latency_class,
                tariff_minor_units_per_msg: tariff,
                regulatory_profile: RegulatoryProfile::LabCoaxOnly,
                encryption_allowed: true,
                rx_only: false,
            },
            loss_ppm,
            base_rtt_ms,
            jitter_ms,
            seq: AtomicU64::new(1),
        }
    }
}

impl TransportAdapter for SimulatedLossyAdapter {
    fn id(&self) -> &str {
        &self.id
    }

    fn capabilities(&self) -> &TransportCapabilities {
        &self.caps
    }

    fn airtime_budget_remaining_ms(&self, _now_ms: u64) -> TransportFuture<'_, Option<u64>> {
        Box::pin(async { Ok(Some(60_000)) })
    }

    fn send_frame<'a>(
        &'a self,
        _peer: &'a PeerEndpoint,
        frame: &'a [u8],
        _deadline_ms: u64,
    ) -> TransportFuture<'a, SendReceipt> {
        let idx = self.seq.fetch_add(1, Ordering::Relaxed);
        let mut rng = SplitMix64::from_label(0x7007_0001, &self.id, idx);
        let draw_ppm = (rng.next_u64() % 1_000_000) as u32;
        let jitter = if self.jitter_ms > 0 {
            rng.next_u64() % (self.jitter_ms + 1)
        } else {
            0
        };
        let airtime_ms = self.base_rtt_ms + jitter;
        let bytes_sent = frame.len();
        let adapter_id = self.id.clone();
        let cost = self.caps.tariff_minor_units_per_msg;
        let fail = draw_ppm < self.loss_ppm;
        Box::pin(async move {
            if fail {
                Err(TransportError::Unavailable(
                    "simulated channel erasure drop".to_string(),
                ))
            } else {
                Ok(SendReceipt {
                    adapter_id,
                    realization_mode: AdapterRealizationMode::Simulated,
                    bytes_sent,
                    airtime_ms,
                    cost_minor_units: cost,
                    fragments_sent: 1,
                })
            }
        })
    }

    fn recv_frame(
        &self,
        _timeout_ms: u64,
    ) -> TransportFuture<'_, Option<aegis_transport::ReceivedFrame>> {
        Box::pin(async { Ok(None) })
    }
}

fn build_task_dag(n_tasks: usize, seed: u64) -> Result<TaskLedger, String> {
    let mut rng = SplitMix64::from_label(seed, "task-ledger-dag", n_tasks as u64);
    let mut ledger = TaskLedger::new(60_000);
    for idx in 1..=n_tasks {
        let mut deps = Vec::new();
        if idx > 8 {
            let parent_a = (rng.bounded_usize(idx - 1) + 1) as u128;
            deps.push(parent_a);
            if idx % 3 == 0 {
                let parent_b = (rng.bounded_usize(idx - 1) + 1) as u128;
                if parent_b != parent_a {
                    deps.push(parent_b);
                }
            }
        }
        let deadline = if idx % 4 == 0 {
            Some(5_000 + ((idx as u64) % 50_000))
        } else {
            None
        };
        let card = TaskCard::new(
            idx as u128,
            deps,
            (idx % 5) as u32,
            deadline,
            Some((idx % 10) as i64),
        );
        ledger
            .insert_task(card)
            .map_err(|e| format!("TaskLedger::insert_task failed: {e:?}"))?;
    }
    Ok(ledger)
}

fn sample_mvcc_batch(version_tag: i64) -> Result<RecordBatch, String> {
    let schema = Arc::new(Schema::new(vec![
        Field::new("seq", DataType::Int64, false),
        Field::new("agent", DataType::Utf8, false),
    ]));
    let seqs = Arc::new(Int64Array::from(vec![version_tag, version_tag + 1]));
    let agents = Arc::new(StringArray::from(vec!["worker-a", "worker-b"]));
    RecordBatch::try_new(schema, vec![seqs, agents])
        .map_err(|e| format!("RecordBatch::try_new failed: {e}"))
}

fn jains_fairness(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 1.0;
    }
    let sum: f64 = values.iter().sum();
    let sum_sq: f64 = values.iter().map(|v| v * v).sum();
    if sum_sq <= 0.0 {
        return 1.0;
    }
    (sum * sum) / ((values.len() as f64) * sum_sq)
}

pub fn run(scale: ScaleTier, cfg: &SuiteRunConfig) -> PillarReportV3 {
    let mut report = PillarReportV3::new("scheduler_fec", scale);

    // -----------------------------------------------------------------------
    // 1. TaskLedger DAG Scheduling (100 .. 100k tasks)
    // -----------------------------------------------------------------------
    let dag_sizes: &[usize] = match scale {
        ScaleTier::S => &[100, 1_000],
        ScaleTier::M => &[100, 1_000, 10_000],
        ScaleTier::L | ScaleTier::XL => &[100, 1_000, 10_000, 100_000],
    };
    for &n_tasks in dag_sizes {
        match build_task_dag(n_tasks, cfg.seed) {
            Ok(mut ledger) => {
                // Prime initial topological cache, then benchmark select + priority ordering under advancing time
                let mut dag_cfg = cfg.clone();
                if n_tasks >= 10_000 {
                    dag_cfg.paired_blocks = dag_cfg.paired_blocks.clamp(12, 24);
                    dag_cfg.warmup_iters = dag_cfg.warmup_iters.clamp(2, 4);
                }
                let (arm, _s, hdr) = measure_single_arm(
                    "scheduler_fec",
                    &format!("task_ledger_dag_{n_tasks}"),
                    "aegis_task_ledger_select_next",
                    scale,
                    true,
                    None,
                    Some(n_tasks as u64),
                    &dag_cfg,
                    |iter| {
                        let now_ms = 1_000 + (iter as u64) * 5;
                        let ready = ledger
                            .ordered_ready_tasks(now_ms)
                            .map_err(|e| format!("ordered_ready_tasks failed: {e:?}"))?;
                        let next_id = ledger
                            .select_next_task(now_ms)
                            .map_err(|e| format!("select_next_task failed: {e:?}"))?
                            .unwrap_or(0);
                        Ok(((ready.len() as u64) ^ (next_id as u64))
                            .to_le_bytes()
                            .to_vec())
                    },
                );
                if let Some(ref rel) = arm.hdr_log_rel_path {
                    report.hdr_artifacts.push((rel.clone(), hdr));
                }
                report.arms.push(arm);
            }
            Err(err) => report
                .notes
                .push(format!("TaskLedger DAG {n_tasks} failed: {err}")),
        }
    }

    // -----------------------------------------------------------------------
    // 2. AdmissionController Open-Loop Overload Fairness (ρ = 0.10 .. 1.05)
    //    Sweeping both Poisson and 2-state bursty MMPP arrivals
    // -----------------------------------------------------------------------
    let sweep_requests = match scale {
        ScaleTier::S => 500usize,
        ScaleTier::M => 1_500usize,
        ScaleTier::L => 4_000usize,
        ScaleTier::XL => 8_000usize,
    };
    let capacity_slots: u32 = 8;
    let service_time_ns: u64 = 1_000_000; // 1 ms nominal service time per slot -> mu = 8000 ops/sec
    let mu_capacity_ops_per_sec =
        (capacity_slots as f64) * (1_000_000_000.0 / (service_time_ns as f64));
    let mut overload_rows = Vec::new();

    for &rho in &DEFAULT_UTILIZATION_SWEEP {
        let target_rate = mu_capacity_ops_per_sec * rho;
        for is_mmpp in [false, true] {
            let schedule = if is_mmpp {
                generate_mmpp_arrivals_ns(sweep_requests, target_rate, rho, cfg.seed ^ 0x7100)
            } else {
                generate_poisson_arrivals_ns(sweep_requests, target_rate, rho, cfg.seed ^ 0x7100)
            };
            let Ok(sched) = schedule else {
                continue;
            };
            let mut controller = AdmissionController::new(
                GrantedResources {
                    cpu_threads: capacity_slots,
                    host_memory_bytes: (capacity_slots as u64) * 64 * 1024 * 1024,
                    accelerator_memory_bytes: 0,
                    io_in_flight: capacity_slots,
                    process_limit: capacity_slots,
                    thread_limit: capacity_slots,
                    fd_limit: 4096,
                },
                (capacity_slots as usize) * 4,
            );
            // Active lease completion min-heap: Reverse((complete_ns, lease_id))
            let mut inflight: BinaryHeap<Reverse<(u64, u128)>> = BinaryHeap::new();
            let mut fg_offered = 0usize;
            let mut fg_admitted = 0usize;
            let mut bg_offered = 0usize;
            let mut bg_admitted = 0usize;
            let mut queued_total = 0usize;
            let mut rejected_total = 0usize;
            let mut sojourn_ns = Vec::with_capacity(sweep_requests);

            for (idx, &arrival_ns) in sched.arrivals_ns.iter().enumerate() {
                // Release completed leases up to `arrival_ns` and drain queued work
                while let Some(&Reverse((done_ns, lease_id))) = inflight.peek() {
                    if done_ns <= arrival_ns {
                        let _popped = inflight.pop();
                        if controller.release(lease_id).is_ok() {
                            if let Some(q_req) = controller.pop_queued() {
                                let now_ms = (done_ns / 1_000_000).max(1);
                                if let AdmissionDecision::Admitted(q_lease) =
                                    controller.admit(q_req, now_ms)
                                {
                                    inflight.push(Reverse((
                                        done_ns + service_time_ns,
                                        q_lease.lease_id,
                                    )));
                                }
                            }
                        }
                    } else {
                        break;
                    }
                }

                let now_ms = (arrival_ns / 1_000_000).max(1);
                let mut req = ResourceRequest::minimal((idx as u128) + 1, WorkKind::NativeTask);
                req.host_memory.bytes = 64 * 1024 * 1024;
                if idx % 3 == 0 {
                    req.priority = Priority::Critical;
                    fg_offered += 1;
                } else {
                    req.priority = Priority::Background;
                    bg_offered += 1;
                }
                let is_fg = req.priority == Priority::Critical;
                match controller.admit(req, now_ms) {
                    AdmissionDecision::Admitted(lease) => {
                        if is_fg {
                            fg_admitted += 1;
                        } else {
                            bg_admitted += 1;
                        }
                        inflight.push(Reverse((arrival_ns + service_time_ns, lease.lease_id)));
                        sojourn_ns.push(service_time_ns);
                    }
                    AdmissionDecision::Queued { position, .. } => {
                        queued_total += 1;
                        sojourn_ns.push(service_time_ns.saturating_mul((position as u64) + 1));
                    }
                    AdmissionDecision::Rejected { .. } => {
                        rejected_total += 1;
                    }
                }
            }

            sojourn_ns.sort_unstable();
            let p99_sojourn_ns = if sojourn_ns.is_empty() {
                0
            } else {
                sojourn_ns[((sojourn_ns.len() - 1) * 99) / 100]
            };
            let fg_rate = (fg_admitted as f64) / (fg_offered.max(1) as f64);
            let bg_rate = (bg_admitted as f64) / (bg_offered.max(1) as f64);
            overload_rows.push(serde_json::json!({
                "process": if is_mmpp { "mmpp_2state_bursty" } else { "poisson" },
                "rho": rho,
                "burst_fraction": sched.burst_fraction,
                "offered": sweep_requests,
                "fg_admit_rate": fg_rate,
                "bg_admit_rate": bg_rate,
                "jains_fairness_index": jains_fairness(&[fg_rate, bg_rate]),
                "queued": queued_total,
                "rejected": rejected_total,
                "service_p99_ns": service_time_ns,
                "sojourn_p99_ns": p99_sojourn_ns,
                "sojourn_to_service_p99_ratio": (p99_sojourn_ns as f64) / (service_time_ns as f64),
            }));
        }
    }
    report.extra_metrics.insert(
        "admission_open_loop_overload_sweep".to_string(),
        serde_json::Value::Array(overload_rows),
    );

    // -----------------------------------------------------------------------
    // 3. MVCC Multi-Thread Disjoint vs Contended Conflict Scaling (1, 2, 4, 8 threads)
    // -----------------------------------------------------------------------
    let mvcc_threads: &[usize] = match scale {
        ScaleTier::S => &[1, 2, 4],
        ScaleTier::M | ScaleTier::L | ScaleTier::XL => &[1, 2, 4, 8],
    };
    let mut mvcc_conflict_stats = serde_json::Map::new();
    let sample_batch = match sample_mvcc_batch(1) {
        Ok(b) => b,
        Err(err) => {
            report.notes.push(err);
            return report;
        }
    };

    for &threads in mvcc_threads {
        for contended in [false, true] {
            let mode_label = if contended {
                "contended_hot_path"
            } else {
                "disjoint_paths"
            };
            let committed_counter = Arc::new(AtomicU64::new(0));
            let conflict_counter = Arc::new(AtomicU64::new(0));
            let mut mvcc_cfg = cfg.clone();
            mvcc_cfg.paired_blocks = mvcc_cfg.paired_blocks.clamp(16, 32);
            mvcc_cfg.warmup_iters = mvcc_cfg.warmup_iters.clamp(2, 4);

            let (arm, _s, hdr) = measure_single_arm(
                "scheduler_fec",
                &format!("mvcc_overlay_{mode_label}_{threads}t"),
                "aegis_mvcc_worktree_overlay",
                scale,
                true,
                None,
                Some((threads * 32) as u64),
                &mvcc_cfg,
                |iter| {
                    let store = Arc::new(MvccStore::new());
                    let _v0 = store.append_version(sample_batch.clone());
                    let overlay = Arc::new(WorktreeMvccOverlay::new(Arc::clone(&store)));
                    let mut handles = Vec::with_capacity(threads);

                    for t in 0..threads {
                        let ov = Arc::clone(&overlay);
                        let st = Arc::clone(&store);
                        let batch = sample_batch.clone();
                        let comm_c = Arc::clone(&committed_counter);
                        let conf_c = Arc::clone(&conflict_counter);
                        handles.push(thread::spawn(move || -> u64 {
                            let mut ok_count = 0u64;
                            for step in 0..32usize {
                                let agent = format!("agent-{t}-{iter}-{step}");
                                if ov.fork_branch(&agent).is_err() {
                                    continue;
                                }
                                let path = if contended {
                                    "src/shared_hot_file.rs".to_string()
                                } else {
                                    format!("src/module_{t}/file_{step}.rs")
                                };
                                let delta = AgentFileDelta {
                                    relative_path: path,
                                    content_blake3: *blake3::hash(agent.as_bytes()).as_bytes(),
                                };
                                if ov.stage_delta(&agent, &[delta], batch.clone()).is_ok() {
                                    match ov.commit_branch(&agent) {
                                        Ok(_) => {
                                            ok_count += 1;
                                            comm_c.fetch_add(1, Ordering::Relaxed);
                                        }
                                        Err(_) => {
                                            conf_c.fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                }
                                if let Some(pinned) = st.read_pinned_latest() {
                                    ok_count = ok_count.wrapping_add(pinned.version() & 1);
                                }
                            }
                            ok_count
                        }));
                    }

                    let mut acc = 0u64;
                    for h in handles {
                        let v = h.join().map_err(|_| "mvcc worker panicked".to_string())?;
                        acc = acc.wrapping_add(v);
                    }
                    Ok(acc.to_le_bytes().to_vec())
                },
            );
            mvcc_conflict_stats.insert(
                format!("{mode_label}_{threads}t"),
                serde_json::json!({
                    "committed": committed_counter.load(Ordering::Acquire),
                    "conflicts_detected": conflict_counter.load(Ordering::Acquire),
                }),
            );
            if let Some(ref rel) = arm.hdr_log_rel_path {
                report.hdr_artifacts.push((rel.clone(), hdr));
            }
            report.arms.push(arm);
        }
    }
    report.extra_metrics.insert(
        "mvcc_conflict_scaling".to_string(),
        serde_json::Value::Object(mvcc_conflict_stats),
    );

    // -----------------------------------------------------------------------
    // 4. AsyncShadowSealer WAL-Only Throughput & Backpressure Telemetry
    // -----------------------------------------------------------------------
    if let Ok(wal_dir) = TempDir::new() {
        let arena = InMemoryEvidenceArena::new(TrustLevel::Prod, 64 * 1024 * 1024, 4 * 1024 * 1024);
        match AsyncShadowSealer::start_wal_only(wal_dir.path(), 512) {
            Ok(sealer) => {
                let mut payload_1k = vec![0u8; 1024];
                SplitMix64::from_label(cfg.seed, "shadow-sealer-1k", 1).fill_bytes(&mut payload_1k);
                let batch_n = 64usize;
                let mut sealer_cfg = cfg.clone();
                sealer_cfg.paired_blocks = sealer_cfg.paired_blocks.clamp(16, 32);
                sealer_cfg.warmup_iters = sealer_cfg.warmup_iters.clamp(2, 4);

                let (arm_sealer, _s_sealer, hdr_sealer) = measure_single_arm(
                    "scheduler_fec",
                    "async_shadow_sealer_wal_64x1KiB",
                    "aegis_async_shadow_sealer_wal",
                    scale,
                    true,
                    Some((batch_n * 1024) as u64),
                    Some((batch_n * 1024) as u64),
                    &sealer_cfg,
                    |iter| {
                        let mut handles = Vec::with_capacity(batch_n);
                        let mut queued = 0u64;
                        let mut backpressured = 0u64;
                        for j in 0..batch_n {
                            let mut p = payload_1k.clone();
                            p[0] = ((iter + j) & 0xFF) as u8;
                            let h = arena
                                .commit_owned(p)
                                .map_err(|e| format!("arena commit_owned failed: {e:?}"))?;
                            match sealer
                                .try_submit(&arena, h)
                                .map_err(|e| format!("sealer try_submit failed: {e:?}"))?
                            {
                                ShadowSealAdmission::Queued(_rx) => queued += 1,
                                ShadowSealAdmission::Backpressured(_) => backpressured += 1,
                            }
                            handles.push(h);
                        }
                        let batch_rcpt = sealer
                            .flush_blocking()
                            .map_err(|e| format!("sealer flush_blocking failed: {e:?}"))?;
                        for h in handles {
                            if arena.release(&h).is_err() {
                                return Err("arena release failed after seal".to_string());
                            }
                        }
                        Ok((queued + backpressured + batch_rcpt.total_bytes)
                            .to_le_bytes()
                            .to_vec())
                    },
                );
                let stats = sealer.stats();
                report.extra_metrics.insert(
                    "shadow_sealer_stats".to_string(),
                    serde_json::json!({
                        "queue_depth": stats.queue_depth,
                        "queued_admissions": stats.queued_admissions,
                        "backpressure_rejections": stats.backpressure_rejections,
                    }),
                );
                if let Some(ref rel) = arm_sealer.hdr_log_rel_path {
                    report.hdr_artifacts.push((rel.clone(), hdr_sealer));
                }
                report.arms.push(arm_sealer);
            }
            Err(err) => {
                report
                    .notes
                    .push(format!("AsyncShadowSealer::start_wal_only failed: {err:?}"));
            }
        }
    }

    // -----------------------------------------------------------------------
    // 5. aegis-wire-fec: Reed-Solomon vs FountainBlockCodec vs RFC 6330 RaptorQ
    //    Across 0%, 5%, 10%, 20%, 30% Erasure Loss + Gilbert-Elliott Burst Channel
    // -----------------------------------------------------------------------
    let fec_payload_len = 8192usize;
    let mut fec_payload = vec![0u8; fec_payload_len];
    SplitMix64::from_label(cfg.seed, "fec-8k-payload", 1).fill_bytes(&mut fec_payload);
    let k_shards = 32usize;
    let shard_len = fec_payload_len / k_shards; // 256 bytes
    let m_repairs = 16usize; // survives up to 33.3% erasures (`16 / 48`)

    let mut pair_labels = Vec::new();
    for &loss_pct in &[0usize, 5, 10, 20, 30] {
        let total_shards = k_shards + m_repairs; // 48
        let drop_count = (total_shards * loss_pct) / 100;
        let mut erased_mask = vec![false; total_shards];
        let mut ge = GilbertElliottChannel::lora_urban(cfg.seed ^ (loss_pct as u64));
        let mut marked = 0usize;
        for idx in 0..total_shards {
            if marked < drop_count
                && (ge.next_erased() || (total_shards - idx) <= (drop_count - marked))
            {
                erased_mask[idx] = true;
                marked += 1;
            }
        }
        // Guarantee exact drop_count <= m_repairs for deterministic apples-to-apples recovery.
        while marked > drop_count {
            if let Some(pos) = erased_mask.iter().rposition(|&e| e) {
                erased_mask[pos] = false;
                marked -= 1;
            }
        }

        let workload_name = format!("fec_8KiB_loss_{loss_pct}pct");

        // Arm A: Reed-Solomon GF(256) MDS erasure coding
        let (arm_rs, s_rs, hdr_rs) = measure_single_arm(
            "scheduler_fec",
            &workload_name,
            "aegis_fec_reed_solomon_gf256",
            scale,
            true,
            Some(fec_payload_len as u64),
            Some((total_shards * shard_len) as u64),
            cfg,
            |_| {
                let data_slices: Vec<&[u8]> = (0..k_shards)
                    .map(|i| &fec_payload[i * shard_len..(i + 1) * shard_len])
                    .collect();
                let mut parity_vecs = vec![vec![0u8; shard_len]; m_repairs];
                let mut parity_refs: Vec<&mut [u8]> =
                    parity_vecs.iter_mut().map(Vec::as_mut_slice).collect();
                rs_erasure_encode_shards(&data_slices, &mut parity_refs)
                    .map_err(|e| format!("rs_erasure_encode_shards failed: {e:?}"))?;

                let mut rx_shards: Vec<Option<&[u8]>> = Vec::with_capacity(total_shards);
                for (i, &slice) in data_slices.iter().enumerate() {
                    rx_shards.push(if erased_mask[i] { None } else { Some(slice) });
                }
                for (r, pvec) in parity_vecs.iter().enumerate() {
                    rx_shards.push(if erased_mask[k_shards + r] {
                        None
                    } else {
                        Some(pvec.as_slice())
                    });
                }
                let mut out_vecs = vec![vec![0u8; shard_len]; k_shards];
                let mut out_refs: Vec<&mut [u8]> =
                    out_vecs.iter_mut().map(Vec::as_mut_slice).collect();
                rs_erasure_reconstruct_shards(k_shards, m_repairs, &rx_shards, &mut out_refs)
                    .map_err(|e| format!("rs_erasure_reconstruct_shards failed: {e:?}"))?;
                if out_vecs[0] != data_slices[0]
                    || out_vecs[k_shards - 1] != data_slices[k_shards - 1]
                {
                    return Err("RS reconstructed payload mismatch".to_string());
                }
                Ok(out_vecs[0][..8].to_vec())
            },
        );

        // Arm B: Pure no_std Cauchy FountainBlockCodec
        let (arm_fountain, s_fountain, hdr_fountain) = measure_single_arm(
            "scheduler_fec",
            &workload_name,
            "aegis_fec_fountain_cauchy",
            scale,
            true,
            Some(fec_payload_len as u64),
            Some((total_shards * (shard_len + 12)) as u64),
            cfg,
            |_| {
                let symbols =
                    FountainBlockCodec::encode_with_repairs(&fec_payload, shard_len, m_repairs)
                        .map_err(|e| format!("FountainBlockCodec::encode failed: {e:?}"))?;
                let received: Vec<_> = symbols
                    .into_iter()
                    .enumerate()
                    .filter(|(i, _)| !erased_mask[*i])
                    .map(|(_, s)| s)
                    .collect();
                let recovered = FountainBlockCodec::decode(&received)
                    .map_err(|e| format!("FountainBlockCodec::decode failed: {e:?}"))?;
                if recovered != fec_payload {
                    return Err("Fountain reconstructed payload mismatch".to_string());
                }
                Ok(recovered[..8].to_vec())
            },
        );

        // Arm C: RFC 6330 RaptorQ comparator
        let (arm_rq, s_rq, hdr_rq) = measure_single_arm(
            "scheduler_fec",
            &workload_name,
            "raptorq_rfc6330",
            scale,
            false,
            Some(fec_payload_len as u64),
            Some((total_shards * shard_len) as u64),
            cfg,
            |_| {
                let (oti, packets) =
                    encode_raptorq(&fec_payload, shard_len as u16, (m_repairs + 4) as u32)
                        .map_err(|e| format!("encode_raptorq failed: {e:?}"))?;
                let received: Vec<Vec<u8>> = packets
                    .into_iter()
                    .enumerate()
                    .filter(|(i, _)| !erased_mask.get(*i).copied().unwrap_or(false))
                    .map(|(_, p)| p)
                    .collect();
                let recovered = decode_raptorq(oti, &received)
                    .map_err(|e| format!("decode_raptorq failed: {e:?}"))?;
                if recovered != fec_payload {
                    return Err("RaptorQ reconstructed payload mismatch".to_string());
                }
                Ok(recovered[..8].to_vec())
            },
        );

        if let Ok(comp) = compare_collected_samples(
            "scheduler_fec",
            &format!("raptorq_vs_rs_loss_{loss_pct}pct"),
            scale,
            &s_rq,
            &s_rs,
            cfg,
        ) {
            report.paired_comparisons.push(comp);
            pair_labels.push((
                format!("raptorq_rfc6330_{loss_pct}pct"),
                format!("aegis_fec_reed_solomon_gf256_{loss_pct}pct"),
            ));
        }
        if let Ok(comp) = compare_collected_samples(
            "scheduler_fec",
            &format!("raptorq_vs_fountain_loss_{loss_pct}pct"),
            scale,
            &s_rq,
            &s_fountain,
            cfg,
        ) {
            report.paired_comparisons.push(comp);
            pair_labels.push((
                format!("raptorq_rfc6330_{loss_pct}pct"),
                format!("aegis_fec_fountain_cauchy_{loss_pct}pct"),
            ));
        }

        for (arm, hdr) in [
            (arm_rs, hdr_rs),
            (arm_fountain, hdr_fountain),
            (arm_rq, hdr_rq),
        ] {
            if let Some(ref rel) = arm.hdr_log_rel_path {
                report.hdr_artifacts.push((rel.clone(), hdr));
            }
            report.arms.push(arm);
        }
    }
    report.finalize_holm_and_winners(&pair_labels);

    // -----------------------------------------------------------------------
    // 6. aegis-transport: TransportRouter under RTT/Jitter/Loss + Partition Fail-Closed
    // -----------------------------------------------------------------------
    if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        && let Ok(store) = DtnBundleStore::open_in_memory()
    {
        let mut router = TransportRouter::new(
            IpnEid {
                node: 1,
                service: 1,
            },
            Arc::new(store),
        );
        router.register_adapter(Arc::new(SimulatedLossyAdapter::new(
            "primary-fast-lossy-20pct",
            LatencyClass::LowLatencyMs,
            200_000, // 20% packet loss
            12,
            8,
            1,
        )));
        router.register_adapter(Arc::new(SimulatedLossyAdapter::new(
            "backup-subsec-lossy-10pct",
            LatencyClass::SubSecond,
            100_000, // 10% packet loss
            85,
            30,
            5,
        )));
        let peer = PeerEndpoint {
            peer_id: "peer-1".to_string(),
            uri: "https://relay.example.test/v1".to_string(),
            pinned_pubkey_hex: None,
            pairing_xx_enrolled: false,
            freq_khz: None,
            sf: None,
            bw_khz: None,
            tx_power_dbm: None,
            encrypted: true,
            data_class: "bench_telemetry".to_string(),
        };
        let dest = IpnEid {
            node: 2,
            service: 7,
        };
        let frame_bytes = vec![0xA5u8; 512];

        // Verify partition fail-closed negative control
        let partition_denied = rt.block_on(async {
            matches!(
                router
                    .dispatch(
                        &peer,
                        dest,
                        &frame_bytes,
                        SideEffectClass::Destructive,
                        ClusterPartitionState::WriterPartitioned,
                        60_000,
                        1_000,
                    )
                    .await,
                Err(TransportError::PartitionPausesSideEffects)
            )
        });

        let mut direct_count = 0u64;
        let mut dtn_fallback_count = 0u64;
        let (arm_router, _s_rt, hdr_rt) = measure_single_arm(
            "scheduler_fec",
            "transport_router_lossy_dtn_512B",
            "aegis_transport_router",
            scale,
            true,
            Some(frame_bytes.len() as u64),
            Some(frame_bytes.len() as u64),
            cfg,
            |iter| {
                let now_ms = 10_000 + (iter as u64) * 10;
                let outcome = rt
                    .block_on(router.dispatch(
                        &peer,
                        dest,
                        &frame_bytes,
                        SideEffectClass::ExternalRead,
                        ClusterPartitionState::WriterReachable,
                        60_000,
                        now_ms,
                    ))
                    .map_err(|e| format!("router.dispatch failed: {e:?}"))?;
                let tag: u64 = match outcome {
                    RouteOutcome::DeliveredDirect(r) => {
                        direct_count += 1;
                        r.bytes_sent as u64
                    }
                    RouteOutcome::QueuedDtnBundle { bundle_id } => {
                        dtn_fallback_count += 1;
                        bundle_id.len() as u64
                    }
                };
                Ok(tag.to_le_bytes().to_vec())
            },
        );
        report.extra_metrics.insert(
            "transport_router_telemetry".to_string(),
            serde_json::json!({
                "partition_fail_closed_verified": partition_denied,
                "direct_deliveries": direct_count,
                "dtn_bpv7_fallbacks": dtn_fallback_count,
            }),
        );
        if let Some(ref rel) = arm_router.hdr_log_rel_path {
            report.hdr_artifacts.push((rel.clone(), hdr_rt));
        }
        report.arms.push(arm_router);
    }

    report
}
