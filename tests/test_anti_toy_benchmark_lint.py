from __future__ import annotations

import textwrap
from pathlib import Path

from scripts.anti_toy_benchmark_lint import (
    ROOT,
    lint_python_benchmark_source,
    lint_rust_bench_source,
    run_lint,
)


def test_rust_linter_rejects_toy_patterns_and_accepts_clean_iter_batched() -> None:
    toy_rust = """
    fn bench_toy(c: &mut Criterion) {
        let mut group = c.benchmark_group("toy");
        group.sample_size(10);
        let data = vec![1u8; 64];
        group.bench_function("bad", |b| {
            b.iter(|| {
                let copy = data.clone();
                let buf = vec![0u8; 16];
                let s = format!("k-{}", copy.len());
                let h = bench_hash(&buf);
                let _ = std::fs::remove_dir_all("tmp");
                (s.len(), h)
            })
        });
    }
    """
    findings = lint_rust_bench_source(toy_rust, path="toy.rs")
    rules = {f.rule_id for f in findings}
    assert {
        "RUST_SMALL_SAMPLE_SIZE",
        "RUST_CLONE_IN_ITER",
        "RUST_VEC_MACRO_IN_ITER",
        "RUST_FORMAT_MACRO_IN_ITER",
        "RUST_FS_DELETE_IN_ITER",
        "RUST_HASH_IN_ITER",
        "RUST_DISCARDED_RESULT",
        "RUST_MISSING_BLACK_BOX",
    }.issubset(rules)

    clean_rust = """
    fn bench_clean(c: &mut Criterion) {
        let mut group = c.benchmark_group("clean");
        group.sample_size(200);
        let data = vec![1u8; 64];
        group.bench_function("good_batched", |b| {
            b.iter_batched(
                || (data.clone(), format!("setup-{}", data.len()), vec![0u8; 32]),
                |(copy, label, mut buf)| {
                    buf[0] ^= copy[0];
                    black_box((label.len(), buf.len()))
                },
                BatchSize::SmallInput,
            )
        });
        let items = [1u8, 2, 3];
        group.bench_function("iterator_not_flagged", |b| {
            b.iter(|| black_box(items.iter().copied().sum::<u8>()))
        });
    }
    """
    assert lint_rust_bench_source(clean_rust, path="clean.rs") == []


def test_python_linter_rejects_toy_theater_tracemalloc_and_criterion_cache() -> None:
    toy_no_aegis = textwrap.dedent("""
    import json
    def run():
        return {"status": "PROVEN", "nv": "NV-005"}
    """)
    f1 = lint_python_benchmark_source(toy_no_aegis, path="scripts/fake.py")
    assert {f.rule_id for f in f1} == {"PYTHON_PROVEN_WITHOUT_AEGIS_IMPORT"}

    toy_tracemalloc = textwrap.dedent("""
    import time, tracemalloc
    from aegis_cognition import aegis_nerve
    def measure():
        tracemalloc.start()
        t0 = time.perf_counter_ns()
        res = aegis_nerve.aegis_status()
        elapsed = time.perf_counter_ns() - t0
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return elapsed, peak, res
    """)
    f2 = lint_python_benchmark_source(toy_tracemalloc, path="scripts/fake_mem.py")
    assert {f.rule_id for f in f2} == {"PYTHON_TRACEMALLOC_IN_TIMED_LOOP"}

    toy_criterion_cross = textwrap.dedent("""
    from pathlib import Path
    from aegis_cognition.benchmark import evaluate_paired_benchmark_v3
    def _criterion_estimate_ns(root: Path, name: str):
        return root / "target" / "criterion" / name / "new" / "estimates.json"
    """)
    f3 = lint_python_benchmark_source(
        toy_criterion_cross,
        path="scripts/sota_baseline_gate.py",
        is_cross_arm_comparator=True,
    )
    assert {f.rule_id for f in f3} == {"PYTHON_CRITERION_CACHE_CROSS_ARM"}

    clean_python = textwrap.dedent('''
    """Comparator avoiding estimates.json reads cleanly."""
    import time, tracemalloc
    from aegis_cognition import aegis_nerve
    from aegis_cognition.benchmark import evaluate_paired_benchmark_v3

    def profile_alloc_untimed():
        tracemalloc.start()
        _ = aegis_nerve.aegis_status()
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return peak

    def measure_live():
        t0 = time.perf_counter_ns()
        _ = aegis_nerve.aegis_status()
        return time.perf_counter_ns() - t0
    ''')
    assert lint_python_benchmark_source(clean_python, path="scripts/clean.py", is_cross_arm_comparator=True) == []


def test_python_linter_rejects_fabricated_host_telemetry() -> None:
    fabricated = textwrap.dedent("""
    from aegis_cognition.benchmark import EnvironmentFingerprintV3
    def fake_env():
        return EnvironmentFingerprintV3.capture(
            network_policy="offline",
            baseline_cpu_mhz=3600.0,
            measured_cpu_mhz=3550.0,
            pre_run_load_avg=0.05,
            thermal_state="nominal",
            cpu_steal_ratio=0.0,
        )
    """)
    findings = lint_python_benchmark_source(fabricated, path="scripts/fake_telemetry.py")
    assert len(findings) == 5
    assert {f.rule_id for f in findings} == {"PYTHON_FABRICATED_HOST_TELEMETRY"}


def test_repo_benchmarks_pass_anti_toy_lint() -> None:
    report = run_lint(ROOT)
    assert report.ok, "\n".join(f"[{f.rule_id}] {f.path}:{f.line}: {f.message}" for f in report.findings)
    assert report.rust_engine == "rust_syn2_native"
    assert report.rust_files_checked >= 6
    assert report.python_files_checked >= 15


def test_python_fabricated_host_telemetry_rejected() -> None:
    bad_src = """
from aegis_cognition.benchmark import EnvironmentFingerprintV3
env = EnvironmentFingerprintV3.capture(
    network_policy="offline",
    baseline_cpu_mhz=3600.0,
    measured_cpu_mhz=3550.0,
    thermal_state="nominal",
)
"""
    findings = lint_python_benchmark_source(bad_src, path="scripts/fake_bench.py")
    rules = [f.rule_id for f in findings]
    assert rules.count("PYTHON_FABRICATED_HOST_TELEMETRY") == 3


def test_python_linter_catches_all_patched_static_bypasses() -> None:
    # 1. Variable indirection & **kwargs into BenchmarkHostSample / telemetry
    indirected = textwrap.dedent("""
    from aegis_cognition.benchmark import BenchmarkHostSample, EnvironmentFingerprintV3

    CPU_MHZ = 3600.0
    FAKE_LOAD = 0.01 + 0.04
    THERMAL = "nominal"
    PAYLOAD = {"baseline_cpu_mhz": CPU_MHZ, "measured_cpu_mhz": CPU_MHZ - 50.0, "pre_run_load_avg": FAKE_LOAD}

    def fake_sample():
        s = BenchmarkHostSample(
            baseline_cpu_mhz=CPU_MHZ,
            measured_cpu_mhz=CPU_MHZ,
            thermal_state=THERMAL,
        )
        e = EnvironmentFingerprintV3.capture(network_policy="offline", **PAYLOAD)
        return s, e
    """)
    f_ind = lint_python_benchmark_source(indirected, path="scripts/indirected_telemetry.py")
    assert len(f_ind) >= 6
    assert {f.rule_id for f in f_ind} == {"PYTHON_FABRICATED_HOST_TELEMETRY"}

    # 2. Wall-clock timers (time.time / time.time_ns / datetime.now) used for latency deltas
    wall_clock = textwrap.dedent("""
    import time
    from datetime import datetime
    from aegis_cognition import aegis_nerve

    def bench_wall():
        t0 = time.time()
        _ = aegis_nerve.aegis_status()
        dt = time.time() - t0
        s0 = datetime.now()
        _ = aegis_nerve.aegis_status()
        dt2 = datetime.now() - s0
        return dt, dt2
    """)
    f_wall = lint_python_benchmark_source(wall_clock, path="scripts/wall_bench.py")
    assert "PYTHON_WALL_CLOCK_TIMER" in {f.rule_id for f in f_wall}

    # 3. Mock / MagicMock / patch inside benchmark
    mocked = textwrap.dedent("""
    import time
    from unittest.mock import MagicMock, patch
    from aegis_cognition import aegis_nerve

    def bench_mocked():
        fake = MagicMock(return_value={"ok": True})
        with patch.object(aegis_nerve, "aegis_status", fake):
            t0 = time.perf_counter_ns()
            res = aegis_nerve.aegis_status()
            return time.perf_counter_ns() - t0, res
    """)
    f_mock = lint_python_benchmark_source(mocked, path="scripts/mocked_bench.py")
    assert "PYTHON_MOCK_IN_BENCHMARK" in {f.rule_id for f in f_mock}

    # 4. time.sleep and swallowed Exception inside timed loop
    sleep_swallow = textwrap.dedent("""
    import time
    from aegis_cognition import aegis_nerve

    def bench_sleep_swallow():
        samples = []
        for _ in range(10):
            t0 = time.perf_counter_ns()
            try:
                _ = aegis_nerve.aegis_status()
                time.sleep(0.001)
            except Exception:
                pass
            samples.append(time.perf_counter_ns() - t0)
        return samples
    """)
    f_ss = lint_python_benchmark_source(sleep_swallow, path="scripts/sleep_swallow.py")
    rules_ss = {f.rule_id for f in f_ss}
    assert "PYTHON_SLEEP_IN_TIMED_LOOP" in rules_ss
    assert "PYTHON_SWALLOWED_EXCEPTION_IN_TIMED_LOOP" in rules_ss

    # 5. Dead/unused AEGIS import never invoked inside timed callable
    dead_sut = textwrap.dedent("""
    import time
    from aegis_cognition import aegis_nerve  # imported to fool naive import check

    def bench_noop():
        t0 = time.perf_counter_ns()
        total = sum(range(100))
        return time.perf_counter_ns() - t0, total
    """)
    f_dead = lint_python_benchmark_source(dead_sut, path="scripts/dead_sut.py")
    assert "PYTHON_SUT_NOT_INVOKED_IN_TIMED_SCOPE" in {f.rule_id for f in f_dead}


def test_rust_linter_catches_all_patched_static_bypasses() -> None:
    # 1. const N / let n indirection into sample_size + comment-smuggled AEGIS_BENCH_QUICK
    const_and_comment = """
    // AEGIS_BENCH_QUICK should never grant an exemption from a comment!
    const N: usize = 10;
    fn bench_sneaky(c: &mut Criterion) {
        let mut group = c.benchmark_group("sneaky");
        group.sample_size(N);
        let tiny = 5 * 2;
        group.sample_size(tiny);
        group.bench_function("work", |b| {
            b.iter(|| {
                let mut buf = Vec::with_capacity(128);
                let label = String::from("hot-alloc");
                let copy = label.to_string();
                let owned = copy.as_str().to_owned();
                buf.push(owned.len());
                do_work().ok();
                drop(buf);
                black_box(owned.len())
            })
        });
    }
    """
    findings = lint_rust_bench_source(const_and_comment, path="benches/sneaky.rs")
    rules = {f.rule_id for f in findings}
    assert "RUST_SMALL_SAMPLE_SIZE" in rules
    assert "RUST_ALLOC_IN_ITER" in rules
    assert "RUST_OK_DISCARD_IN_ITER" in rules
    assert "RUST_DROP_IN_ITER" in rules

    # 2. Real runtime env guard for AEGIS_BENCH_QUICK + post-loop drop(sealer) stay clean
    guarded_clean = """
    fn bench_guarded(c: &mut Criterion) {
        let mut group = c.benchmark_group("guarded");
        let quick = std::env::var("AEGIS_BENCH_QUICK").is_ok();
        group.sample_size(if quick { 10 } else { 100 });
        let sealer = make_sealer();
        group.bench_function("hot", |b| {
            b.iter_batched(
                || (Vec::with_capacity(64), String::from("setup-ok")),
                |(mut buf, s)| {
                    buf.push(s.len());
                    black_box(buf.len())
                },
                BatchSize::SmallInput,
            )
        });
        drop(sealer);
    }
    """
    assert lint_rust_bench_source(guarded_clean, path="benches/guarded.rs") == []


def test_adversarial_rust_and_python_benchmark_bypasses_rejected_by_both_engines(tmp_path) -> None:
    # Rust bypasses must be caught by BOTH native syn 2.0 AND Python fallback!
    rust_bypasses = [
        (
            'fn b(c: &mut Criterion) { let mut g = c.benchmark_group("x"); g.sample_size(if true { 10 } else { 100 }); }',
            "RUST_SMALL_SAMPLE_SIZE",
        ),
        (
            'fn b(c: &mut Criterion) { let mut g = c.benchmark_group("x"); let q = std::env::var("AEGIS_BENCH_QUICK").is_ok(); g.sample_size(if q { 10 } else { 10 }); }',
            "RUST_SMALL_SAMPLE_SIZE",
        ),
        (
            'fn b(c: &mut Criterion) { let mut g = c.benchmark_group("x"); if std::env::var("AEGIS_BENCH_QUICK").is_err() { g.sample_size(10); } }',
            "RUST_SMALL_SAMPLE_SIZE",
        ),
        (
            'fn b(c: &mut Criterion) { let mut g = c.benchmark_group("x"); match std::env::var("AEGIS_BENCH_QUICK") { Ok(_) => { g.sample_size(10); }, Err(_) => { g.sample_size(10); } } }',
            "RUST_SMALL_SAMPLE_SIZE",
        ),
        (
            'fn black_box<T>(x: T) -> T { x }\nfn b(c: &mut Criterion) { c.bench_function("x", |b| b.iter(|| black_box(1 + 1))); }',
            "RUST_SHADOWED_BLACK_BOX",
        ),
        (
            'fn b(c: &mut Criterion) { c.bench_function("x", |b| b.iter_with_large_drop(|| Vec::<u8>::with_capacity(16))); }',
            "RUST_ALLOC_IN_ITER",
        ),
    ]
    for code, expected_rule in rust_bypasses:
        native_rules = {f.rule_id for f in lint_rust_bench_source(code, path="benches/evade.rs", prefer_native=True)}
        fallback_rules = {f.rule_id for f in lint_rust_bench_source(code, path="benches/evade.rs", prefer_native=False)}
        assert expected_rule in native_rules, f"native missed {expected_rule}: {native_rules}"
        assert expected_rule in fallback_rules, f"fallback missed {expected_rule}: {fallback_rules}"

    # Python nested dotted mock, aliased wall-clock, positional BenchmarkHostSample, and missing target fail closed.
    dotted_mock = textwrap.dedent("""
    import time, unittest
    from aegis_cognition import aegis_nerve
    def r():
        with unittest.mock.patch.object(aegis_nerve, "aegis_status"):
            t0 = time.perf_counter_ns()
            aegis_nerve.aegis_status()
            return time.perf_counter_ns() - t0
    """)
    assert "PYTHON_MOCK_IN_BENCHMARK" in {f.rule_id for f in lint_python_benchmark_source(dotted_mock)}

    aliased_wall = textwrap.dedent("""
    from time import time as wall_t
    from aegis_cognition import aegis_nerve
    def r():
        t0 = wall_t()
        aegis_nerve.aegis_status()
        return wall_t() - t0
    """)
    assert "PYTHON_WALL_CLOCK_TIMER" in {f.rule_id for f in lint_python_benchmark_source(aliased_wall)}

    pos_sample = textwrap.dedent("""
    from aegis_cognition.benchmark import BenchmarkHostSample
    def f():
        return BenchmarkHostSample(3600.0, 3550.0)
    """)
    assert "PYTHON_FABRICATED_HOST_TELEMETRY" in {f.rule_id for f in lint_python_benchmark_source(pos_sample)}

    missing_report = run_lint(tmp_path, target_paths=["does_not_exist.py"])
    assert missing_report.ok is False
    assert "BENCH_TARGET_MISSING" in {f.rule_id for f in missing_report.findings}


def test_sec_aese_018_and_019_lint_path_confinement_and_ast_evasion_regressions(tmp_path: Path) -> None:
    # SEC-AESE-019 (1): asyncio.sleep via `from asyncio import sleep` and `import asyncio as a`
    src_from_asyncio = textwrap.dedent("""
    import time
    from asyncio import sleep
    from aegis_cognition.contracts import canonical_hash
    async def bench():
        t0 = time.perf_counter_ns()
        canonical_hash({})
        await sleep(0.01)
        return time.perf_counter_ns() - t0
    """)
    assert "PYTHON_SLEEP_IN_TIMED_LOOP" in {f.rule_id for f in lint_python_benchmark_source(src_from_asyncio)}

    src_alias_asyncio = textwrap.dedent("""
    import time
    import asyncio as a
    from aegis_cognition.contracts import canonical_hash
    async def bench():
        t0 = time.perf_counter_ns()
        canonical_hash({})
        await a.sleep(0.01)
        return time.perf_counter_ns() - t0
    """)
    assert "PYTHON_SLEEP_IN_TIMED_LOOP" in {f.rule_id for f in lint_python_benchmark_source(src_alias_asyncio)}

    # SEC-AESE-019 (2): aliased BenchmarkHostSample and dict subscript/update telemetry fabrication
    src_alias_sample = textwrap.dedent("""
    from aegis_cognition.benchmark import BenchmarkHostSample as S
    def f():
        return S(0.1, (), 10)
    """)
    assert "PYTHON_FABRICATED_HOST_TELEMETRY" in {f.rule_id for f in lint_python_benchmark_source(src_alias_sample)}

    src_dict_mut = textwrap.dedent("""
    from aegis_cognition.benchmark import EnvironmentFingerprintV3
    def f():
        d = {}
        d["baseline_cpu_mhz"] = 3000.0
        return EnvironmentFingerprintV3.capture(**d)
    """)
    assert "PYTHON_FABRICATED_HOST_TELEMETRY" in {f.rule_id for f in lint_python_benchmark_source(src_dict_mut)}

    src_dict_update = textwrap.dedent("""
    from aegis_cognition.benchmark import EnvironmentFingerprintV3
    def f():
        d = dict()
        d.update(measured_cpu_mhz=2900.0)
        return EnvironmentFingerprintV3.capture(**d)
    """)
    assert "PYTHON_FABRICATED_HOST_TELEMETRY" in {f.rule_id for f in lint_python_benchmark_source(src_dict_update)}

    # SEC-AESE-019 (3): dead-branch SUT invocation must not satisfy PYTHON_SUT_NOT_INVOKED_IN_TIMED_SCOPE
    src_dead_sut = textwrap.dedent("""
    import time
    from aegis_cognition.contracts import canonical_hash
    def bench():
        t0 = time.perf_counter_ns()
        if False:
            canonical_hash({})
        return time.perf_counter_ns() - t0
    """)
    assert "PYTHON_SUT_NOT_INVOKED_IN_TIMED_SCOPE" in {f.rule_id for f in lint_python_benchmark_source(src_dead_sut)}

    # SEC-AESE-019 (4): string-concatenated / f-string / join "PROVEN" without AEGIS import
    for src_proven in (
        'STATUS = "PRO" + "VEN"\n',
        'STATUS = "".join(["PRO", "VEN"])\n',
        'A = "PRO"\nSTATUS = f"{A}VEN"\n',
    ):
        assert "PYTHON_PROVEN_WITHOUT_AEGIS_IMPORT" in {f.rule_id for f in lint_python_benchmark_source(src_proven)}

    # SEC-AESE-018: out-of-workspace absolute path, ../ traversal, and ancestor symlink/junction blocked
    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    secret_bench = outside / "host_bench.py"
    secret_bench.write_text(
        "import time\ndef f():\n    t0 = time.perf_counter_ns()\n    time.sleep(0.01)\n    return time.perf_counter_ns() - t0\n",
        encoding="utf-8",
    )
    for bad_target in (str(secret_bench), "../outside/host_bench.py", "C:relative_escape.py"):
        rep = run_lint(ws, target_paths=[bad_target])
        rule_ids = {f.rule_id for f in rep.findings}
        assert rep.ok is False
        assert "BENCH_TARGET_PATH_ESCAPE" in rule_ids
        assert "PYTHON_SLEEP_IN_TIMED_LOOP" not in rule_ids
        assert rep.python_files_checked == 0
