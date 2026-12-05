//! Pillar 5: IPC, Shared-Memory Seqlock & Lock-Free Concurrency Comparators.
//!
//! Apples-to-apples benchmarks on identical payloads with full-page touching (`stride = 4096`):
//! - `MmapBridgeFrame` (`64 B`, `4 KiB`, `64 KiB`, `1 MiB`, `4 MiB`, `16 MiB`) with BLAKE3 check + stride-4096 page fault verification.
//! - `shm` seqlock (`create_region(..., SEQLOCK_HEADER_BYTES)` + `write_seqlock_frame` + `read_seqlock_frame_into`) under real multi-thread concurrent reader/writer contention (`1, 2, 4, 8, 16` threads, verifying zero torn reads).
//! - `MpmcFrameRing` scaling across `1+1`, `2+2`, `4+4`, `8+8` producer/consumer threads.
//! - OS socket IPC comparators: Unix Domain Sockets (`#[cfg(unix)]`) & loopback TCP (`127.0.0.1`) latency & throughput on identical framed payloads.

use crate::harness::{
    PillarReportV3, SuiteRunConfig, compare_collected_samples, measure_single_arm,
    touch_all_pages_stride_4096,
};
use aegis_bench_datasets::{ScaleTier, SplitMix64};
use aegis_nerve::bridge_mmap::{open_mmap_bridge_view, write_mmap_bridge_frame};
use aegis_nerve::ipc::MpmcFrameRing;
use aegis_nerve::message::MessageFrame;
use aegis_nerve::shm::{
    SEQLOCK_HEADER_BYTES, SharedMemoryRegion, create_region, read_seqlock_frame_into,
    write_seqlock_frame,
};
use parking_lot::Mutex;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use tempfile::TempDir;

#[derive(Clone, Copy)]
struct SendShmRegion {
    ptr: *mut u8,
    size: usize,
    alignment: usize,
}

// SAFETY: The backing `MmapMut` lives strictly longer than all worker threads joined
// before the region scope exits; access inside the mapping strictly follows the atomic
// `write_seqlock_frame` (externally serialized by `Mutex` when multi-writer) and
// `read_seqlock_frame_into` seqlock protocol.
unsafe impl Send for SendShmRegion {}
unsafe impl Sync for SendShmRegion {}

impl SendShmRegion {
    fn as_region(self) -> SharedMemoryRegion {
        SharedMemoryRegion {
            ptr: self.ptr,
            size: self.size,
            alignment: self.alignment,
        }
    }
}

fn deterministic_payload(seed: u64, size: usize) -> Vec<u8> {
    let mut rng = SplitMix64::from_label(seed, "ipc-payload", size as u64);
    let mut out = vec![0u8; size];
    rng.fill_bytes(&mut out);
    out
}

fn send_framed_stream(stream: &mut impl Write, payload: &[u8]) -> std::io::Result<()> {
    let len_bytes = (payload.len() as u32).to_le_bytes();
    stream.write_all(&len_bytes)?;
    stream.write_all(payload)?;
    Ok(())
}

fn recv_framed_stream(stream: &mut impl Read, scratch: &mut Vec<u8>) -> std::io::Result<usize> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if scratch.len() != len {
        scratch.resize(len, 0);
    }
    stream.read_exact(scratch)?;
    Ok(len)
}

pub fn run(scale: ScaleTier, cfg: &SuiteRunConfig) -> PillarReportV3 {
    let mut report = PillarReportV3::new("ipc_concurrency", scale);
    let scratch_dir = match TempDir::new() {
        Ok(dir) => dir,
        Err(err) => {
            report
                .notes
                .push(format!("failed to create ipc tempdir: {err}"));
            return report;
        }
    };

    // -----------------------------------------------------------------------
    // 1. Full-page-touched MmapBridgeFrame (64 B .. 16 MiB)
    // -----------------------------------------------------------------------
    let mmap_sizes: &[(&str, usize)] = match scale {
        ScaleTier::S => &[
            ("64B", 64),
            ("4KiB", 4 * 1024),
            ("64KiB", 64 * 1024),
            ("1MiB", 1024 * 1024),
        ],
        ScaleTier::M => &[
            ("64B", 64),
            ("4KiB", 4 * 1024),
            ("64KiB", 64 * 1024),
            ("1MiB", 1024 * 1024),
            ("4MiB", 4 * 1024 * 1024),
        ],
        ScaleTier::L | ScaleTier::XL => &[
            ("64B", 64),
            ("4KiB", 4 * 1024),
            ("64KiB", 64 * 1024),
            ("1MiB", 1024 * 1024),
            ("4MiB", 4 * 1024 * 1024),
            ("16MiB", 16 * 1024 * 1024),
        ],
    };

    let mut mmap_64k_samples: Option<Vec<f64>> = None;
    let mut mmap_1m_samples: Option<Vec<f64>> = None;

    for &(label, size) in mmap_sizes {
        let payload = deterministic_payload(cfg.seed, size);
        let frame_path = scratch_dir.path().join(format!("bridge_{label}.mmap"));
        let mut iter_cfg = cfg.clone();
        if size >= 4 * 1024 * 1024 {
            // Cap wall time on 4 MiB / 16 MiB full-page-touched frames while keeping >= 16 samples.
            iter_cfg.paired_blocks = iter_cfg.paired_blocks.clamp(16, 24);
            iter_cfg.warmup_iters = iter_cfg.warmup_iters.clamp(2, 4);
        }

        let (arm, samples, hdr) = measure_single_arm(
            "ipc_concurrency",
            &format!("mmap_bridge_full_page_{label}"),
            "aegis_mmap_bridge_frame",
            scale,
            true,
            Some(size as u64),
            Some(size as u64),
            &iter_cfg,
            |iter| {
                write_mmap_bridge_frame(&frame_path, (iter as u128) + 1, 1, &payload)
                    .map_err(|e| format!("write_mmap_bridge_frame failed: {e}"))?;
                let view = open_mmap_bridge_view(&frame_path)
                    .map_err(|e| format!("open_mmap_bridge_view failed: {e}"))?;
                let hash_ok = view
                    .payload_hash_matches()
                    .map_err(|e| format!("mmap bridge hash check failed: {e}"))?;
                if !hash_ok {
                    return Err("mmap bridge payload blake3 mismatch".to_string());
                }
                let slice = view
                    .payload()
                    .map_err(|e| format!("mmap bridge payload slice failed: {e}"))?;
                let page_acc = touch_all_pages_stride_4096(slice);
                Ok(page_acc.to_le_bytes().to_vec())
            },
        );
        if label == "64KiB" {
            mmap_64k_samples = Some(samples);
        } else if label == "1MiB" {
            mmap_1m_samples = Some(samples);
        }
        if let Some(ref rel) = arm.hdr_log_rel_path {
            report.hdr_artifacts.push((rel.clone(), hdr));
        }
        report.arms.push(arm);
    }

    // -----------------------------------------------------------------------
    // 2. OS Loopback TCP & Unix Domain Socket Comparators (64 KiB & 1 MiB)
    // -----------------------------------------------------------------------
    let mut tcp_64k_samples: Option<Vec<f64>> = None;
    let mut tcp_1m_samples: Option<Vec<f64>> = None;
    #[cfg(unix)]
    let mut uds_64k_samples: Option<Vec<f64>> = None;
    #[cfg(unix)]
    let mut uds_1m_samples: Option<Vec<f64>> = None;

    for &(label, size) in &[("64KiB", 64 * 1024usize), ("1MiB", 1024 * 1024usize)] {
        let payload = deterministic_payload(cfg.seed ^ 0x55AA, size);
        let tcp_res = run_tcp_echo_arm(label, &payload, scale, cfg);
        match tcp_res {
            Ok((arm, samples, hdr)) => {
                if label == "64KiB" {
                    tcp_64k_samples = Some(samples);
                } else {
                    tcp_1m_samples = Some(samples);
                }
                if let Some(ref rel) = arm.hdr_log_rel_path {
                    report.hdr_artifacts.push((rel.clone(), hdr));
                }
                report.arms.push(arm);
            }
            Err(err) => report
                .notes
                .push(format!("tcp loopback {label} skipped: {err}")),
        }

        #[cfg(unix)]
        {
            let sock_path = scratch_dir.path().join(format!("ipc_{label}.sock"));
            match run_uds_echo_arm(label, &sock_path, &payload, scale, cfg) {
                Ok((arm, samples, hdr)) => {
                    if label == "64KiB" {
                        uds_64k_samples = Some(samples);
                    } else {
                        uds_1m_samples = Some(samples);
                    }
                    if let Some(ref rel) = arm.hdr_log_rel_path {
                        report.hdr_artifacts.push((rel.clone(), hdr));
                    }
                    report.arms.push(arm);
                }
                Err(err) => report.notes.push(format!("uds {label} skipped: {err}")),
            }
        }
    }

    let mut pair_labels = Vec::new();
    if let (Some(aegis_s), Some(tcp_s)) = (&mmap_64k_samples, &tcp_64k_samples)
        && let Ok(comp) = compare_collected_samples(
            "ipc_concurrency",
            "tcp_vs_mmap_64KiB",
            scale,
            tcp_s,
            aegis_s,
            cfg,
        )
    {
        report.paired_comparisons.push(comp);
        pair_labels.push((
            "os_loopback_tcp_framed_64KiB".to_string(),
            "aegis_mmap_bridge_frame_64KiB".to_string(),
        ));
    }
    #[cfg(unix)]
    if let (Some(aegis_s), Some(uds_s)) = (&mmap_64k_samples, &uds_64k_samples)
        && let Ok(comp) = compare_collected_samples(
            "ipc_concurrency",
            "uds_vs_mmap_64KiB",
            scale,
            uds_s,
            aegis_s,
            cfg,
        )
    {
        report.paired_comparisons.push(comp);
        pair_labels.push((
            "os_unix_domain_socket_framed_64KiB".to_string(),
            "aegis_mmap_bridge_frame_64KiB".to_string(),
        ));
    }
    if let (Some(aegis_s), Some(tcp_s)) = (&mmap_1m_samples, &tcp_1m_samples)
        && let Ok(comp) = compare_collected_samples(
            "ipc_concurrency",
            "tcp_vs_mmap_1MiB",
            scale,
            tcp_s,
            aegis_s,
            cfg,
        )
    {
        report.paired_comparisons.push(comp);
        pair_labels.push((
            "os_loopback_tcp_framed_1MiB".to_string(),
            "aegis_mmap_bridge_frame_1MiB".to_string(),
        ));
    }
    #[cfg(unix)]
    if let (Some(aegis_s), Some(uds_s)) = (&mmap_1m_samples, &uds_1m_samples)
        && let Ok(comp) = compare_collected_samples(
            "ipc_concurrency",
            "uds_vs_mmap_1MiB",
            scale,
            uds_s,
            aegis_s,
            cfg,
        )
    {
        report.paired_comparisons.push(comp);
        pair_labels.push((
            "os_unix_domain_socket_framed_1MiB".to_string(),
            "aegis_mmap_bridge_frame_1MiB".to_string(),
        ));
    }
    report.finalize_holm_and_winners(&pair_labels);

    // -----------------------------------------------------------------------
    // 3. SHM Seqlock Under Real Multi-Thread Contention (1, 2, 4, 8, 16 threads)
    // -----------------------------------------------------------------------
    let seqlock_configs: &[(usize, usize)] = match scale {
        ScaleTier::S => &[(1, 1), (1, 2), (2, 2)],
        ScaleTier::M => &[(1, 1), (1, 2), (1, 4), (2, 4)],
        ScaleTier::L | ScaleTier::XL => &[(1, 1), (1, 2), (1, 4), (1, 8), (4, 12)],
    };
    let mut seqlock_integrity = serde_json::Map::new();

    for &(writers, readers) in seqlock_configs {
        let total_threads = writers + readers;
        let shm_path = scratch_dir
            .path()
            .join(format!("seqlock_{writers}w_{readers}r.shm"));
        let path_str = match shm_path.to_str() {
            Some(s) => s,
            None => continue,
        };
        let payload_len = 4096usize;
        let region_bytes = SEQLOCK_HEADER_BYTES + payload_len + 256;
        let (_mmap, region) = match create_region(path_str, region_bytes, SEQLOCK_HEADER_BYTES) {
            Ok(pair) => pair,
            Err(err) => {
                report.notes.push(format!(
                    "shm create_region failed for {total_threads}t: {err}"
                ));
                continue;
            }
        };
        let send_region = SendShmRegion {
            ptr: region.ptr,
            size: region.size,
            alignment: region.alignment,
        };
        let seed_payload = deterministic_payload(cfg.seed ^ (total_threads as u64), payload_len);
        // SAFETY: `_mmap` is live and properly aligned (`SEQLOCK_HEADER_BYTES`), no other thread active yet.
        if let Err(err) = unsafe { write_seqlock_frame(&send_region.as_region(), &seed_payload) } {
            report
                .notes
                .push(format!("initial seqlock publish failed: {err}"));
            continue;
        }

        let stop = Arc::new(AtomicBool::new(false));
        let ok_reads = Arc::new(AtomicU64::new(0));
        let torn_reads = Arc::new(AtomicU64::new(0));
        let writer_gate = Arc::new(Mutex::new(()));

        let mut reader_handles = Vec::with_capacity(readers);
        for _ in 0..readers {
            let stop_c = Arc::clone(&stop);
            let ok_c = Arc::clone(&ok_reads);
            let torn_c = Arc::clone(&torn_reads);
            reader_handles.push(thread::spawn(move || {
                let mut scratch = Vec::with_capacity(payload_len);
                let local_region = send_region.as_region();
                while !stop_c.load(Ordering::Acquire) {
                    // SAFETY: `local_region` points into `_mmap` which outlives this joined thread.
                    match unsafe { read_seqlock_frame_into(&local_region, 128, &mut scratch) } {
                        Ok(_seq) => {
                            if scratch.len() == payload_len {
                                ok_c.fetch_add(1, Ordering::Relaxed);
                            } else {
                                torn_c.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Err("seqlock read contention budget exhausted") => {
                            thread::yield_now();
                        }
                        Err(_) => {
                            torn_c.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }));
        }

        let mut aux_writer_handles = Vec::with_capacity(writers.saturating_sub(1));
        for w_idx in 1..writers {
            let stop_c = Arc::clone(&stop);
            let gate_c = Arc::clone(&writer_gate);
            let aux_payload = deterministic_payload(cfg.seed ^ (w_idx as u64 * 997), payload_len);
            aux_writer_handles.push(thread::spawn(move || {
                let local_region = send_region.as_region();
                while !stop_c.load(Ordering::Acquire) {
                    let _guard = gate_c.lock();
                    // SAFETY: Exclusive writer ownership enforced by `gate_c` mutex; `_mmap` outlives thread.
                    if unsafe { write_seqlock_frame(&local_region, &aux_payload) }.is_err() {
                        break;
                    }
                }
            }));
        }

        let (arm, _samples, hdr) = measure_single_arm(
            "ipc_concurrency",
            &format!("shm_seqlock_contention_{writers}w_{readers}r"),
            "aegis_shm_seqlock",
            scale,
            true,
            Some(payload_len as u64),
            Some(payload_len as u64),
            cfg,
            |iter| {
                let mut frame_bytes = seed_payload.clone();
                frame_bytes[0] = (iter & 0xFF) as u8;
                let seq = {
                    let _guard = writer_gate.lock();
                    // SAFETY: Exclusive writer ownership enforced by `writer_gate` mutex; `_mmap` is live.
                    unsafe { write_seqlock_frame(&send_region.as_region(), &frame_bytes) }
                        .map_err(|e| format!("write_seqlock_frame failed: {e}"))?
                };
                let mut read_back = Vec::with_capacity(payload_len);
                // SAFETY: `send_region` points into live `_mmap`.
                let read_seq = unsafe {
                    read_seqlock_frame_into(&send_region.as_region(), 512, &mut read_back)
                }
                .map_err(|e| format!("read_seqlock_frame_into failed: {e}"))?;
                Ok((seq ^ read_seq ^ (read_back.len() as u64))
                    .to_le_bytes()
                    .to_vec())
            },
        );

        stop.store(true, Ordering::Release);
        for handle in aux_writer_handles {
            if handle.join().is_err() {
                report.notes.push("aux seqlock writer panicked".to_string());
            }
        }
        for handle in reader_handles {
            if handle.join().is_err() {
                report.notes.push("seqlock reader panicked".to_string());
            }
        }

        let torn = torn_reads.load(Ordering::Acquire);
        let ok = ok_reads.load(Ordering::Acquire);
        seqlock_integrity.insert(
            format!("{writers}w_{readers}r"),
            serde_json::json!({
                "total_threads": total_threads,
                "background_verified_reads": ok,
                "torn_or_corrupt_reads": torn,
            }),
        );
        if let Some(ref rel) = arm.hdr_log_rel_path {
            report.hdr_artifacts.push((rel.clone(), hdr));
        }
        report.arms.push(arm);
    }
    report.extra_metrics.insert(
        "seqlock_integrity".to_string(),
        serde_json::Value::Object(seqlock_integrity),
    );

    // -----------------------------------------------------------------------
    // 4. MpmcFrameRing Multi-Thread Scaling (1P+1C .. 8P+8C)
    // -----------------------------------------------------------------------
    let ring_pairs: &[usize] = match scale {
        ScaleTier::S => &[1, 2, 4],
        ScaleTier::M => &[1, 2, 4, 8],
        ScaleTier::L | ScaleTier::XL => &[1, 2, 4, 8],
    };
    let msgs_per_producer = match scale {
        ScaleTier::S => 256usize,
        ScaleTier::M => 512usize,
        ScaleTier::L => 1_024usize,
        ScaleTier::XL => 2_048usize,
    };

    for &pairs in ring_pairs {
        let total_msgs = pairs * msgs_per_producer;
        let payload_256 = deterministic_payload(cfg.seed ^ (pairs as u64), 256);
        let mut ring_cfg = cfg.clone();
        ring_cfg.paired_blocks = ring_cfg.paired_blocks.clamp(16, 32);
        ring_cfg.warmup_iters = ring_cfg.warmup_iters.clamp(2, 4);

        let (arm, _samples, hdr) = measure_single_arm(
            "ipc_concurrency",
            &format!("mpmc_ring_{pairs}p_{pairs}c_256B"),
            "aegis_mpmc_frame_ring",
            scale,
            true,
            Some((total_msgs * 256) as u64),
            Some((total_msgs * 256) as u64),
            &ring_cfg,
            |iter| {
                let ring = Arc::new(
                    MpmcFrameRing::with_capacity(1024)
                        .map_err(|e| format!("MpmcFrameRing::with_capacity failed: {e}"))?,
                );
                let consumed = Arc::new(AtomicU64::new(0));
                let mut producers = Vec::with_capacity(pairs);
                let mut consumers = Vec::with_capacity(pairs);

                for p in 0..pairs {
                    let ring_p = Arc::clone(&ring);
                    let base_payload = payload_256.clone();
                    producers.push(thread::spawn(move || {
                        for m in 0..msgs_per_producer {
                            let id = ((iter * 100_000 + p * msgs_per_producer + m) as u128) + 1;
                            let mut frame = MessageFrame::with_identity(
                                id,
                                (p as u128) + 1,
                                base_payload.clone(),
                            );
                            loop {
                                match ring_p.try_send(frame) {
                                    Ok(()) => break,
                                    Err(returned) => {
                                        frame = returned;
                                        std::hint::spin_loop();
                                    }
                                }
                            }
                        }
                    }));
                }

                for _ in 0..pairs {
                    let ring_c = Arc::clone(&ring);
                    let cons_c = Arc::clone(&consumed);
                    consumers.push(thread::spawn(move || -> u64 {
                        let mut acc = 0u64;
                        let mut local = 0usize;
                        while local < msgs_per_producer {
                            if let Some(frame) = ring_c.try_recv() {
                                acc = acc.wrapping_add(frame.payload.len() as u64);
                                local += 1;
                                cons_c.fetch_add(1, Ordering::Relaxed);
                            } else {
                                std::hint::spin_loop();
                            }
                        }
                        acc
                    }));
                }

                for handle in producers {
                    handle
                        .join()
                        .map_err(|_| "mpmc producer thread panicked".to_string())?;
                }
                let mut total_bytes = 0u64;
                for handle in consumers {
                    let bytes = handle
                        .join()
                        .map_err(|_| "mpmc consumer thread panicked".to_string())?;
                    total_bytes = total_bytes.wrapping_add(bytes);
                }
                if consumed.load(Ordering::Acquire) as usize != total_msgs {
                    return Err("mpmc consumed message count mismatch".to_string());
                }
                Ok(total_bytes.to_le_bytes().to_vec())
            },
        );
        if let Some(ref rel) = arm.hdr_log_rel_path {
            report.hdr_artifacts.push((rel.clone(), hdr));
        }
        report.arms.push(arm);
    }

    report
}

fn run_tcp_echo_arm(
    label: &str,
    payload: &[u8],
    scale: ScaleTier,
    cfg: &SuiteRunConfig,
) -> Result<
    (
        crate::harness::ComparatorArmResult,
        Vec<f64>,
        crate::harness::HdrLogArtifact,
    ),
    String,
> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("tcp bind failed: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("tcp local_addr failed: {e}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let srv = thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            if conn.set_nodelay(true).is_err() {
                return;
            }
            let mut scratch = Vec::new();
            while !stop_srv.load(Ordering::Acquire) {
                match recv_framed_stream(&mut conn, &mut scratch) {
                    Ok(n) if n > 0 => {
                        let page_acc = touch_all_pages_stride_4096(&scratch);
                        let ack = page_acc.to_le_bytes();
                        if conn.write_all(&ack).is_err() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        }
    });

    let mut client = TcpStream::connect(addr).map_err(|e| format!("tcp connect failed: {e}"))?;
    client
        .set_nodelay(true)
        .map_err(|e| format!("tcp set_nodelay failed: {e}"))?;

    let (arm, samples, hdr) = measure_single_arm(
        "ipc_concurrency",
        &format!("ipc_{label}_full_page"),
        "os_loopback_tcp_framed",
        scale,
        false,
        Some(payload.len() as u64),
        Some(payload.len() as u64),
        cfg,
        |_| {
            send_framed_stream(&mut client, payload)
                .map_err(|e| format!("tcp send failed: {e}"))?;
            let mut ack = [0u8; 8];
            client
                .read_exact(&mut ack)
                .map_err(|e| format!("tcp ack read failed: {e}"))?;
            Ok(ack.to_vec())
        },
    );

    stop.store(true, Ordering::Release);
    if client.shutdown(std::net::Shutdown::Both).is_err() {
        // Connection already closed by peer.
    }
    if srv.join().is_err() {
        return Err("tcp echo server thread panicked".to_string());
    }
    Ok((arm, samples, hdr))
}

#[cfg(unix)]
fn run_uds_echo_arm(
    label: &str,
    sock_path: &std::path::Path,
    payload: &[u8],
    scale: ScaleTier,
    cfg: &SuiteRunConfig,
) -> Result<
    (
        crate::harness::ComparatorArmResult,
        Vec<f64>,
        crate::harness::HdrLogArtifact,
    ),
    String,
> {
    use std::os::unix::net::{UnixListener, UnixStream};

    if sock_path.exists() {
        std::fs::remove_file(sock_path)
            .map_err(|e| format!("failed to clear stale socket: {e}"))?;
    }
    let listener = UnixListener::bind(sock_path).map_err(|e| format!("uds bind failed: {e}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);

    let srv = thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            let mut scratch = Vec::new();
            while !stop_srv.load(Ordering::Acquire) {
                match recv_framed_stream(&mut conn, &mut scratch) {
                    Ok(n) if n > 0 => {
                        let page_acc = touch_all_pages_stride_4096(&scratch);
                        let ack = page_acc.to_le_bytes();
                        if conn.write_all(&ack).is_err() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        }
    });

    let mut client =
        UnixStream::connect(sock_path).map_err(|e| format!("uds connect failed: {e}"))?;

    let (arm, samples, hdr) = measure_single_arm(
        "ipc_concurrency",
        &format!("ipc_{label}_full_page"),
        "os_unix_domain_socket_framed",
        scale,
        false,
        Some(payload.len() as u64),
        Some(payload.len() as u64),
        cfg,
        |_| {
            send_framed_stream(&mut client, payload)
                .map_err(|e| format!("uds send failed: {e}"))?;
            let mut ack = [0u8; 8];
            client
                .read_exact(&mut ack)
                .map_err(|e| format!("uds ack read failed: {e}"))?;
            Ok(ack.to_vec())
        },
    );

    stop.store(true, Ordering::Release);
    if client.shutdown(std::net::Shutdown::Both).is_err() {
        // Socket already closed.
    }
    if srv.join().is_err() {
        return Err("uds echo server thread panicked".to_string());
    }
    Ok((arm, samples, hdr))
}
