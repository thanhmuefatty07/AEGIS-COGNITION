//! Cross-platform 8-pillar AEGIS Benchmark Comparator Suite CLI (`aegis-bench-suite`).
//!
//! Usage:
//! ```text
//! aegis-bench-suite --tier H1 --scales S,M --pillars all --output-dir .local/tmp/bench-v3
//! aegis-bench-suite --tier H0 --scales S,M,L --pillars serialization,storage_replay --ci --proven
//! ```

mod harness;
mod pillars;

use aegis_bench::{
    EnvironmentFingerprintV3, HostSampleV3, run_canary_sensitivity_self_test, run_sut_canary_check,
};
use aegis_bench_datasets::ScaleTier;
use clap::Parser;
use harness::{
    HardwareTier, SuiteReportV3, SuiteRunConfig, compute_honest_verdict,
    external_comparator_inventory, write_suite_outputs,
};
use std::path::PathBuf;
use std::str::FromStr;

const ALL_PILLARS: [&str; 8] = [
    "serialization",
    "storage_replay",
    "search_hybrid",
    "graph_engines",
    "ipc_concurrency",
    "sandbox_os",
    "scheduler_fec",
    "gt96_aese",
];

#[derive(Debug, Parser)]
#[command(
    name = "aegis-bench-suite",
    version,
    about = "AEGIS-COGNITION standalone 8-pillar apples-to-apples benchmark suite (Canonical V3 JSON)"
)]
struct Cli {
    /// Hardware profile tier (`H0` bare-metal, `H1` workstation/macOS, `H2` cloud VM)
    #[arg(long, default_value = "H1")]
    tier: String,

    /// Comma-separated scale tiers (`S,M,L,XL`)
    #[arg(long, default_value = "S")]
    scales: String,

    /// Comma-separated pillar list or `all`
    #[arg(long, default_value = "all")]
    pillars: String,

    /// Output directory for canonical V3 JSON, HDR logs, and CSV summary matrices
    #[arg(long, default_value = ".local/tmp/aegis-bench-suite")]
    output_dir: PathBuf,

    /// Enforce CI statistical power (`resamples = 10_000`) and strict canary validation
    #[arg(long, default_value_t = false)]
    ci: bool,

    /// Require clean environment + passing canaries to emit `PROVEN` (fail closed otherwise)
    #[arg(long, default_value_t = false)]
    proven: bool,

    /// Master deterministic SplitMix64 seed
    #[arg(long, default_value_t = 0xAE61_5BEE_2026_1205)]
    seed: u64,

    /// Optional repository root used by AST graph extraction (never emitted as host path)
    #[arg(long)]
    repo_root: Option<PathBuf>,

    /// Internal child-process mode used by `storage_replay` for real SIGKILL crash-prefix recovery
    #[arg(long, hide = true)]
    internal_crash_writer: Option<String>,

    /// Internal target path for `--internal-crash-writer`
    #[arg(long, hide = true)]
    internal_crash_path: Option<PathBuf>,

    /// Internal event/row count for `--internal-crash-writer`
    #[arg(long, hide = true, default_value_t = 5000)]
    internal_crash_count: usize,

    /// Internal fsync mode for `--internal-crash-writer`
    #[arg(long, hide = true, default_value_t = true)]
    internal_crash_fsync: bool,
}

fn parse_scales(raw: &str) -> Result<Vec<ScaleTier>, String> {
    let mut scales = Vec::new();
    for tok in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let tier = ScaleTier::from_str(tok).map_err(|e| e.to_string())?;
        if !scales.contains(&tier) {
            scales.push(tier);
        }
    }
    if scales.is_empty() {
        return Err("at least one scale tier (S,M,L,XL) must be specified".to_string());
    }
    Ok(scales)
}

fn parse_pillars(raw: &str) -> Result<Vec<String>, String> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("all") {
        return Ok(ALL_PILLARS.iter().map(|s| (*s).to_string()).collect());
    }
    let mut selected = Vec::new();
    for tok in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let norm = tok.to_ascii_lowercase();
        if !ALL_PILLARS.contains(&norm.as_str()) {
            return Err(format!(
                "unknown pillar '{tok}'; expected one of: {}",
                ALL_PILLARS.join(", ")
            ));
        }
        if !selected.contains(&norm) {
            selected.push(norm);
        }
    }
    if selected.is_empty() {
        return Err("at least one pillar must be specified".to_string());
    }
    Ok(selected)
}

fn run_aegis_sut_canary() -> Result<aegis_bench::SutCanaryReport, String> {
    let payload_n: Vec<u8> = (0..16_384).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
    let payload_2n: Vec<u8> = (0..65_536).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
    let fresh_a: Vec<u8> = (0..4096).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
    let fresh_b: Vec<u8> = (0..4096).map(|i| ((i * 29 + 11) & 0xFF) as u8).collect();

    let sut = |input: &[u8]| -> Vec<u8> {
        let digest = aegis_nerve::hot_engine::simd_blake3_hash(input);
        digest.to_vec()
    };
    let validator = |input: &[u8], out: &[u8], _digest: &str| -> bool {
        out == aegis_nerve::hot_engine::simd_blake3_hash(input).as_slice()
    };

    run_sut_canary_check(
        b"aegis-nerve::hot_engine::simd_blake3_hash::v3",
        &payload_n,
        &payload_2n,
        &[fresh_a.as_slice(), fresh_b.as_slice()],
        16,
        1.15,
        sut,
        validator,
    )
    .map_err(|e| format!("SUT canary check error: {e}"))
}

fn main() {
    let cli = Cli::parse();

    // Child-process crash writer path for real SIGKILL durability tests
    if let Some(engine) = cli.internal_crash_writer.as_deref() {
        let Some(path) = cli.internal_crash_path.as_deref() else {
            eprintln!("missing --internal-crash-path");
            std::process::exit(2);
        };
        if let Err(err) = pillars::storage_replay::run_crash_writer_subprocess(
            engine,
            path,
            cli.internal_crash_count,
            cli.internal_crash_fsync,
        ) {
            eprintln!("crash writer error: {err}");
            std::process::exit(1);
        }
        return;
    }

    let tier = match HardwareTier::parse(&cli.tier) {
        Ok(t) => t,
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(2);
        }
    };
    let scales = match parse_scales(&cli.scales) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(2);
        }
    };
    let selected_pillars = match parse_pillars(&cli.pillars) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(2);
        }
    };

    let cfg = SuiteRunConfig::new(tier, cli.ci, cli.proven, cli.seed, cli.repo_root.clone());

    let before_sample = HostSampleV3::capture();
    let canary_self_test = run_canary_sensitivity_self_test().ok();
    let sut_canary = run_aegis_sut_canary().ok();

    let mut pillar_reports = Vec::new();
    let mut winner_table = Vec::new();
    let mut all_pillars_passed = true;

    for &scale in &scales {
        for pillar_name in &selected_pillars {
            let report = match pillar_name.as_str() {
                "serialization" => pillars::serialization::run(scale, &cfg),
                "storage_replay" => pillars::storage_replay::run(scale, &cfg),
                "search_hybrid" => pillars::search_hybrid::run(scale, &cfg),
                "graph_engines" => pillars::graph_engines::run(scale, &cfg),
                "ipc_concurrency" => pillars::ipc_concurrency::run(scale, &cfg),
                "sandbox_os" => pillars::sandbox_os::run(scale, &cfg),
                "scheduler_fec" => pillars::scheduler_fec::run(scale, &cfg),
                "gt96_aese" => pillars::gt96_aese::run(scale, &cfg),
                other => {
                    eprintln!("unexpected pillar '{other}'");
                    std::process::exit(2);
                }
            };
            if !report.passed {
                all_pillars_passed = false;
            }
            winner_table.extend(report.winner_rows.clone());
            pillar_reports.push(report);
        }
    }

    let after_sample = HostSampleV3::capture();
    let env = EnvironmentFingerprintV3::capture_interval(
        &before_sample,
        &after_sample,
        "offline-benchmark",
    );
    let env_check = env.evaluate_contamination(false);
    let canary_ok = canary_self_test.as_ref().is_some_and(|r| r.passed)
        && sut_canary.as_ref().is_some_and(|r| r.passed);
    let (verdict_label, verdict_reasons) =
        compute_honest_verdict(cli.proven, &env_check, canary_ok, all_pillars_passed);

    let mut suite_report = SuiteReportV3 {
        schema: harness::SUITE_REPORT_SCHEMA_V3.to_string(),
        hardware_tier: tier,
        ci_mode: cli.ci,
        proven_requested: cli.proven,
        verdict_label: verdict_label.clone(),
        verdict_reasons,
        git_sha: env.git_sha.clone(),
        environment: env,
        environment_check: env_check,
        canary_self_test,
        sut_canary,
        scales_executed: scales,
        pillars_executed: selected_pillars,
        comparator_crates: external_comparator_inventory(),
        pillars: pillar_reports,
        winner_table,
        artifact_sha256: String::new(),
    };

    if let Err(err) = write_suite_outputs(&cli.output_dir, &mut suite_report) {
        eprintln!("failed writing suite outputs: {err}");
        std::process::exit(1);
    }

    println!(
        "aegis-bench-suite complete | tier={} | verdict={} | pillars={} | winners={} | sha256={}",
        tier.as_str(),
        verdict_label,
        suite_report.pillars.len(),
        suite_report.winner_table.len(),
        suite_report.artifact_sha256
    );

    if (cli.ci || cli.proven) && verdict_label == "NOT_VERIFIED" {
        eprintln!(
            "fail-closed exit: verdict=NOT_VERIFIED reasons={:?}",
            suite_report.verdict_reasons
        );
        std::process::exit(1);
    }
}
