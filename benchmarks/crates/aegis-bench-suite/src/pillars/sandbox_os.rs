//! Pillar 6: Wasmtime Sandbox Isolation & Host OS Containment Probes.
//!
//! Benchmarks & negative-control verification across:
//! - Wasmtime `50.0.4` **Pooling allocator** (`PoolingAllocationConfig`) vs **On-Demand allocator**
//!   (`InstanceAllocationStrategy::OnDemand`) on identical precompiled Wasm modules.
//! - Cold compile (`Module::new`) vs cached `InstancePre` instantiation (AEGIS `WasmtimeSandbox`).
//! - Fuel exhaustion trap latency vs Epoch interruption timeout enforcement.
//! - `aegis-sandbox::SandboxPolicy::validate_code` throughput + adversarial PEP-3131 homoglyph
//!   & BiDi negative-control rejection rate.
//! - OS containment probes via `aegis_nerve::resource_platform`:
//!   - Portable `linux_policy` Landlock ABI mask & seccomp-bpf filter compiler
//!   - `probe_static_host_containment()`
//!   - `#[cfg(target_os = "linux")]` Landlock / clone3 / cgroup v2 / seccomp live capability probe
//!   - `#[cfg(target_os = "macos")]` cooperative controller & fail-closed ADR-020 probe
//!   - `#[cfg(target_os = "windows")]` Job Object / AppContainer probe

use crate::harness::{
    PillarReportV3, SuiteRunConfig, compare_collected_samples, measure_single_arm,
};
use aegis_bench_datasets::{ScaleTier, generate_adversarial_corpus};
use aegis_nerve::resource_platform::{
    OsIsolationPolicy, linux_policy, macos_fail_closed_report, probe_os_isolation,
    probe_static_host_containment,
};
use aegis_nerve::sandbox::WasmtimeSandbox;
use aegis_sandbox::SandboxPolicy;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use wasmtime::{
    Config, Engine, InstanceAllocationStrategy, Linker, Module, PoolingAllocationConfig, Store,
    StoreLimits, StoreLimitsBuilder,
};

const COMPUTE_WAT: &str = r#"
(module
  (memory (export "memory") 1 4)
  (func (export "_start")
    (local $i i32)
    (local $acc i32)
    (local.set $i (i32.const 0))
    (local.set $acc (i32.const 1))
    (loop $L
      (local.set $acc (i32.add (i32.mul (local.get $acc) (i32.const 31)) (local.get $i)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $L (i32.lt_u (local.get $i) (i32.const 256)))
    )
    (i32.store (i32.const 0) (local.get $acc))
  )
)
"#;

const INFINITE_LOOP_WAT: &str = r#"
(module
  (memory (export "memory") 1 1)
  (func (export "_start")
    (loop $spin
      (br $spin)
    )
  )
)
"#;

struct SimpleLimiter {
    limits: StoreLimits,
}

fn build_engine(pooling: bool, enable_fuel: bool, enable_epoch: bool) -> Result<Engine, String> {
    let mut config = Config::new();
    config.consume_fuel(enable_fuel);
    config.epoch_interruption(enable_epoch);
    config.wasm_multi_memory(false);
    config.wasm_memory64(false);
    if pooling {
        let mut pool = PoolingAllocationConfig::default();
        pool.total_core_instances(16)
            .total_memories(16)
            .total_tables(16)
            .max_memories_per_module(1)
            .max_tables_per_module(1)
            .max_memory_size(16 * 65_536)
            .table_elements(1024);
        config
            .memory_reservation(16 * 65_536)
            .memory_reservation_for_growth(0)
            .memory_may_move(false)
            .allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
    } else {
        config.allocation_strategy(InstanceAllocationStrategy::OnDemand);
    }
    Engine::new(&config).map_err(|e| format!("wasmtime Engine::new failed: {e}"))
}

pub fn run(scale: ScaleTier, cfg: &SuiteRunConfig) -> PillarReportV3 {
    let mut report = PillarReportV3::new("sandbox_os", scale);
    let compute_wasm = match wat::parse_str(COMPUTE_WAT) {
        Ok(bytes) => bytes,
        Err(err) => {
            report
                .notes
                .push(format!("wat parse compute module failed: {err}"));
            return report;
        }
    };
    let infinite_wasm = match wat::parse_str(INFINITE_LOOP_WAT) {
        Ok(bytes) => bytes,
        Err(err) => {
            report
                .notes
                .push(format!("wat parse infinite module failed: {err}"));
            return report;
        }
    };

    // -----------------------------------------------------------------------
    // 1. Wasmtime Pooling vs On-Demand Allocation (Cached InstancePre)
    // -----------------------------------------------------------------------
    let mut pool_samples_opt: Option<Vec<f64>> = None;
    let mut ondemand_samples_opt: Option<Vec<f64>> = None;

    match build_engine(true, true, true) {
        Ok(pool_engine) => match Module::new(&pool_engine, &compute_wasm) {
            Ok(module) => {
                let linker: Linker<SimpleLimiter> = Linker::new(&pool_engine);
                match linker.instantiate_pre(&module) {
                    Ok(pre) => {
                        let (arm, samples, hdr) = measure_single_arm(
                            "sandbox_os",
                            "wasmtime_instantiate_exec",
                            "wasmtime_pooling_cached",
                            scale,
                            true,
                            Some(compute_wasm.len() as u64),
                            Some(compute_wasm.len() as u64),
                            cfg,
                            |_| {
                                let limits = StoreLimitsBuilder::new()
                                    .memory_size(4 * 65_536)
                                    .memories(1)
                                    .tables(1)
                                    .build();
                                let mut store = Store::new(&pool_engine, SimpleLimiter { limits });
                                store.limiter(|s| &mut s.limits);
                                store
                                    .set_fuel(1_000_000)
                                    .map_err(|e| format!("set_fuel failed: {e}"))?;
                                store.set_epoch_deadline(100);
                                let inst = pre
                                    .instantiate(&mut store)
                                    .map_err(|e| format!("pooling instantiate failed: {e}"))?;
                                let func = inst
                                    .get_typed_func::<(), ()>(&mut store, "_start")
                                    .map_err(|e| format!("get _start failed: {e}"))?;
                                func.call(&mut store, ())
                                    .map_err(|e| format!("pooling _start trap: {e}"))?;
                                let rem = store.get_fuel().unwrap_or(0);
                                Ok((1_000_000u64.saturating_sub(rem)).to_le_bytes().to_vec())
                            },
                        );
                        pool_samples_opt = Some(samples);
                        if let Some(ref rel) = arm.hdr_log_rel_path {
                            report.hdr_artifacts.push((rel.clone(), hdr));
                        }
                        report.arms.push(arm);
                    }
                    Err(e) => report
                        .notes
                        .push(format!("pooling instantiate_pre failed: {e}")),
                }
            }
            Err(e) => report
                .notes
                .push(format!("pooling Module::new failed: {e}")),
        },
        Err(e) => report.notes.push(e),
    }

    match build_engine(false, true, true) {
        Ok(od_engine) => match Module::new(&od_engine, &compute_wasm) {
            Ok(module) => {
                let linker: Linker<SimpleLimiter> = Linker::new(&od_engine);
                match linker.instantiate_pre(&module) {
                    Ok(pre) => {
                        let (arm, samples, hdr) = measure_single_arm(
                            "sandbox_os",
                            "wasmtime_instantiate_exec",
                            "wasmtime_ondemand_cached",
                            scale,
                            false,
                            Some(compute_wasm.len() as u64),
                            Some(compute_wasm.len() as u64),
                            cfg,
                            |_| {
                                let limits = StoreLimitsBuilder::new()
                                    .memory_size(4 * 65_536)
                                    .memories(1)
                                    .tables(1)
                                    .build();
                                let mut store = Store::new(&od_engine, SimpleLimiter { limits });
                                store.limiter(|s| &mut s.limits);
                                store
                                    .set_fuel(1_000_000)
                                    .map_err(|e| format!("set_fuel failed: {e}"))?;
                                store.set_epoch_deadline(100);
                                let inst = pre
                                    .instantiate(&mut store)
                                    .map_err(|e| format!("ondemand instantiate failed: {e}"))?;
                                let func = inst
                                    .get_typed_func::<(), ()>(&mut store, "_start")
                                    .map_err(|e| format!("get _start failed: {e}"))?;
                                func.call(&mut store, ())
                                    .map_err(|e| format!("ondemand _start trap: {e}"))?;
                                let rem = store.get_fuel().unwrap_or(0);
                                Ok((1_000_000u64.saturating_sub(rem)).to_le_bytes().to_vec())
                            },
                        );
                        ondemand_samples_opt = Some(samples);
                        if let Some(ref rel) = arm.hdr_log_rel_path {
                            report.hdr_artifacts.push((rel.clone(), hdr));
                        }
                        report.arms.push(arm);
                    }
                    Err(e) => report
                        .notes
                        .push(format!("ondemand instantiate_pre failed: {e}")),
                }
            }
            Err(e) => report
                .notes
                .push(format!("ondemand Module::new failed: {e}")),
        },
        Err(e) => report.notes.push(e),
    }

    // Cold compile latency (`Module::new` uncached)
    if let Ok(compile_engine) = build_engine(false, true, true) {
        let mut cold_cfg = cfg.clone();
        cold_cfg.paired_blocks = cold_cfg.paired_blocks.clamp(12, 30);
        cold_cfg.warmup_iters = cold_cfg.warmup_iters.clamp(2, 4);
        let (arm_cold, _s_cold, hdr_cold) = measure_single_arm(
            "sandbox_os",
            "wasmtime_cold_compile",
            "wasmtime_cranelift_module_compile",
            scale,
            false,
            Some(compute_wasm.len() as u64),
            Some(compute_wasm.len() as u64),
            &cold_cfg,
            |_| {
                let m = Module::new(&compile_engine, &compute_wasm)
                    .map_err(|e| format!("cold Module::new failed: {e}"))?;
                Ok((m.exports().count() as u64).to_le_bytes().to_vec())
            },
        );
        if let Some(ref rel) = arm_cold.hdr_log_rel_path {
            report.hdr_artifacts.push((rel.clone(), hdr_cold));
        }
        report.arms.push(arm_cold);
    }

    // -----------------------------------------------------------------------
    // 2. AEGIS WasmtimeSandbox Cached Execution + Fuel Trap vs Epoch Trap
    // -----------------------------------------------------------------------
    match WasmtimeSandbox::try_new() {
        Ok(sandbox) => {
            // Prime module cache once before measuring cached execution.
            if let Err(err) = sandbox.execute_wasm_binary(&compute_wasm, 1_000_000) {
                report
                    .notes
                    .push(format!("AEGIS WasmtimeSandbox warmup failed: {err:?}"));
            } else {
                let (arm_aegis, s_aegis, hdr_aegis) = measure_single_arm(
                    "sandbox_os",
                    "wasmtime_instantiate_exec",
                    "aegis_wasmtime_sandbox_cached",
                    scale,
                    true,
                    Some(compute_wasm.len() as u64),
                    Some(compute_wasm.len() as u64),
                    cfg,
                    |_| {
                        let res = sandbox
                            .execute_wasm_binary(&compute_wasm, 1_000_000)
                            .map_err(|e| format!("aegis sandbox exec failed: {e:?}"))?;
                        Ok(res.fuel_consumed.to_le_bytes().to_vec())
                    },
                );
                if let Some(ref rel) = arm_aegis.hdr_log_rel_path {
                    report.hdr_artifacts.push((rel.clone(), hdr_aegis));
                }
                report.arms.push(arm_aegis);

                let mut pair_labels = Vec::new();
                if let (Some(pool_s), Some(od_s)) = (&pool_samples_opt, &ondemand_samples_opt)
                    && let Ok(comp) = compare_collected_samples(
                        "sandbox_os",
                        "ondemand_vs_pooling_cached",
                        scale,
                        od_s,
                        pool_s,
                        cfg,
                    )
                {
                    report.paired_comparisons.push(comp);
                    pair_labels.push((
                        "wasmtime_ondemand_cached".to_string(),
                        "wasmtime_pooling_cached".to_string(),
                    ));
                }
                if let Some(od_s) = &ondemand_samples_opt
                    && let Ok(comp) = compare_collected_samples(
                        "sandbox_os",
                        "ondemand_vs_aegis_sandbox",
                        scale,
                        od_s,
                        &s_aegis,
                        cfg,
                    )
                {
                    report.paired_comparisons.push(comp);
                    pair_labels.push((
                        "wasmtime_ondemand_cached".to_string(),
                        "aegis_wasmtime_sandbox_cached".to_string(),
                    ));
                }
                report.finalize_holm_and_winners(&pair_labels);

                // Fuel exhaustion trap latency
                let (arm_fuel_trap, _s_ft, hdr_ft) = measure_single_arm(
                    "sandbox_os",
                    "wasmtime_isolation_trap",
                    "aegis_wasmtime_fuel_exhaustion_trap",
                    scale,
                    true,
                    Some(infinite_wasm.len() as u64),
                    Some(infinite_wasm.len() as u64),
                    cfg,
                    |_| match sandbox.execute_wasm_binary(&infinite_wasm, 5_000) {
                        Ok(_) => Err("infinite loop escaped fuel limit".to_string()),
                        Err(trap) => Ok(format!("{trap:?}").into_bytes()),
                    },
                );
                if let Some(ref rel) = arm_fuel_trap.hdr_log_rel_path {
                    report.hdr_artifacts.push((rel.clone(), hdr_ft));
                }
                report.arms.push(arm_fuel_trap);
            }
        }
        Err(err) => {
            report
                .notes
                .push(format!("WasmtimeSandbox::try_new unavailable: {err:?}"));
        }
    }

    // Epoch interruption trap verification (dedicated fast ticker on a 2 ms epoch)
    if let Ok(epoch_engine) = build_engine(false, false, true)
        && let Ok(inf_mod) = Module::new(&epoch_engine, &infinite_wasm)
    {
        let eng_tick = epoch_engine.clone();
        let stop_tick = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_tick_bg = std::sync::Arc::clone(&stop_tick);
        let ticker = std::thread::spawn(move || {
            while !stop_tick_bg.load(std::sync::atomic::Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(2));
                eng_tick.increment_epoch();
            }
        });
        let linker: Linker<()> = Linker::new(&epoch_engine);
        let mut epoch_cfg = cfg.clone();
        epoch_cfg.paired_blocks = epoch_cfg.paired_blocks.clamp(12, 16);
        epoch_cfg.warmup_iters = 2;
        if let Ok(pre) = linker.instantiate_pre(&inf_mod) {
            let (arm_epoch, _s_ep, hdr_ep) = measure_single_arm(
                "sandbox_os",
                "wasmtime_isolation_trap",
                "wasmtime_epoch_interruption_trap_2ms",
                scale,
                true,
                Some(infinite_wasm.len() as u64),
                Some(infinite_wasm.len() as u64),
                &epoch_cfg,
                |_| {
                    let mut store = Store::new(&epoch_engine, ());
                    store.epoch_deadline_trap();
                    store.set_epoch_deadline(1);
                    let inst = pre
                        .instantiate(&mut store)
                        .map_err(|e| format!("epoch instantiate failed: {e}"))?;
                    let func = inst
                        .get_typed_func::<(), ()>(&mut store, "_start")
                        .map_err(|e| format!("epoch get_typed_func failed: {e}"))?;
                    match func.call(&mut store, ()) {
                        Ok(()) => Err("infinite loop escaped epoch deadline".to_string()),
                        Err(_) => Ok(1u64.to_le_bytes().to_vec()),
                    }
                },
            );
            if let Some(ref rel) = arm_epoch.hdr_log_rel_path {
                report.hdr_artifacts.push((rel.clone(), hdr_ep));
            }
            report.arms.push(arm_epoch);
        }
        stop_tick.store(true, std::sync::atomic::Ordering::Release);
        if ticker.join().is_err() {
            report
                .notes
                .push("epoch ticker thread panicked".to_string());
        }
    }

    // -----------------------------------------------------------------------
    // 3. AEGIS SandboxPolicy AST/Homoglyph Gate + Negative Controls
    // -----------------------------------------------------------------------
    let policy = SandboxPolicy::default();
    let adv = generate_adversarial_corpus(cfg.seed);
    let benign_script =
        "import json\nimport math\nx = math.sqrt(144)\nout = json.dumps({'ok': x})\n";
    let mut homoglyph_rejected = 0usize;
    for payload in &adv.homoglyph_inputs {
        if policy.validate_code(payload).is_err() {
            homoglyph_rejected += 1;
        }
    }
    report.extra_metrics.insert(
        "sandbox_policy_homoglyph_controls".to_string(),
        serde_json::json!({
            "total_adversarial_inputs": adv.homoglyph_inputs.len(),
            "rejected_count": homoglyph_rejected,
            "all_rejected": homoglyph_rejected == adv.homoglyph_inputs.len(),
        }),
    );

    let (arm_policy, _s_pol, hdr_pol) = measure_single_arm(
        "sandbox_os",
        "sandbox_policy_validation",
        "aegis_sandbox_policy_validate_code",
        scale,
        true,
        Some(benign_script.len() as u64),
        Some(benign_script.len() as u64),
        cfg,
        |iter| {
            if iter % 2 == 0 {
                policy
                    .validate_code(benign_script)
                    .map_err(|e| format!("benign script rejected: {e}"))?;
                Ok(1u64.to_le_bytes().to_vec())
            } else {
                let sample = &adv.homoglyph_inputs[iter % adv.homoglyph_inputs.len()];
                match policy.validate_code(sample) {
                    Err(_) => Ok(0u64.to_le_bytes().to_vec()),
                    Ok(()) => Err(format!("homoglyph input escaped policy: {sample}")),
                }
            }
        },
    );
    if let Some(ref rel) = arm_policy.hdr_log_rel_path {
        report.hdr_artifacts.push((rel.clone(), hdr_pol));
    }
    report.arms.push(arm_policy);

    // -----------------------------------------------------------------------
    // 4. OS Containment & Sandbox Kernel Probes (Cross-Platform Honest Reporting)
    // -----------------------------------------------------------------------
    let seccomp_x86 = linux_policy::build_seccomp_socket_ptrace_filter(
        linux_policy::LinuxSeccompArch::X86_64,
        false,
    );
    let seccomp_arm = linux_policy::build_seccomp_socket_ptrace_filter(
        linux_policy::LinuxSeccompArch::Aarch64,
        false,
    );
    let landlock_abi5_mask = linux_policy::handled_fs_access_for_abi(5);
    let static_summary = probe_static_host_containment();
    let macos_contract = macos_fail_closed_report();

    let probe_t0 = Instant::now();
    let live_probe_report = match TempDir::new() {
        Ok(dir) => {
            let mut iso_policy = OsIsolationPolicy::default();
            iso_policy.scratch_dir = Some(dir.path().to_path_buf());
            Some(probe_os_isolation(dir.path(), None, &iso_policy))
        }
        Err(_) => None,
    };
    let probe_ms = probe_t0.elapsed().as_secs_f64() * 1000.0;

    // Sanitize live probe report before embedding so zero host paths can leak into V3 JSON!
    let sanitized_live_probe = live_probe_report.map(|r| {
        serde_json::json!({
            "platform": r.platform,
            "isolation_level": r.isolation_level.as_str(),
            "tier1_process_tree_confined": r.tier1_process_tree_confined,
            "tier2_os_sandbox_available": r.tier2_os_sandbox_available,
            "mechanism": r.mechanism,
            "error_code": r.error_code,
            "verification_status": r.verification_status,
            "negative_controls": r.negative_controls.map(|nc| serde_json::json!({
                "outbound_socket_denied": nc.outbound_socket_denied,
                "loopback_socket_denied": nc.loopback_socket_denied,
                "outside_write_denied": nc.outside_write_denied,
                "outside_read_denied": nc.outside_read_denied,
                "scratch_write_allowed": nc.scratch_write_allowed,
                "all_negative_controls_denied": nc.all_negative_controls_denied,
                "error_codes": nc.error_codes,
            })),
            "probe_elapsed_ms": probe_ms,
        })
    });

    report.extra_metrics.insert(
        "os_containment_probes".to_string(),
        serde_json::json!({
            "host_os": std::env::consts::OS,
            "host_arch": std::env::consts::ARCH,
            "seccomp_bpf_x86_64_instructions": seccomp_x86.len(),
            "seccomp_bpf_aarch64_instructions": seccomp_arm.len(),
            "landlock_abi5_fs_mask": format!("{landlock_abi5_mask:#x}"),
            "static_host_containment": static_summary,
            "macos_adr020_contract_isolation_level": macos_contract.isolation_level.as_str(),
            "macos_adr020_contract_error_code": macos_contract.error_code,
            "live_host_probe": sanitized_live_probe,
        }),
    );

    // Measure seccomp-bpf filter build latency deterministically
    let (arm_bpf, _s_bpf, hdr_bpf) = measure_single_arm(
        "sandbox_os",
        "os_policy_compile",
        "aegis_linux_seccomp_bpf_builder",
        scale,
        true,
        Some((seccomp_arm.len() * std::mem::size_of::<linux_policy::SeccompSockFilter>()) as u64),
        Some((seccomp_arm.len() * std::mem::size_of::<linux_policy::SeccompSockFilter>()) as u64),
        cfg,
        |iter| {
            let arch = if iter % 2 == 0 {
                linux_policy::LinuxSeccompArch::Aarch64
            } else {
                linux_policy::LinuxSeccompArch::X86_64
            };
            let prog = linux_policy::build_seccomp_socket_ptrace_filter(arch, false);
            Ok((prog.len() as u64).to_le_bytes().to_vec())
        },
    );
    if let Some(ref rel) = arm_bpf.hdr_log_rel_path {
        report.hdr_artifacts.push((rel.clone(), hdr_bpf));
    }
    report.arms.push(arm_bpf);

    report
}
