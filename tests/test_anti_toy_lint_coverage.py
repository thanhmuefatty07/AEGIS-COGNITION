from __future__ import annotations

import textwrap
from pathlib import Path

from scripts.aese_inventory import _scope_for, build_inventory
from scripts.anti_toy_benchmark_lint import (
    ROOT,
    _discover_rust_bench_files,
    lint_python_benchmark_source,
    lint_receipt_host_paths,
    lint_rust_bench_source,
)


def test_discover_rust_bench_files_covers_crates_and_standalone_benchmarks(tmp_path: Path) -> None:
    repo_discovered = {p.relative_to(ROOT).as_posix() for p in _discover_rust_bench_files(ROOT)}
    assert "core/rust/crates/aegis-accel-kernels/benches/accel_bench.rs" in repo_discovered
    assert "aegis-plugins/aegis-search-sdk/benches/search_bench.rs" in repo_discovered

    crate_bench = tmp_path / "core" / "rust" / "crates" / "demo-kernels" / "benches" / "demo_bench.rs"
    standalone_bench = tmp_path / "benchmarks" / "crates" / "aegis-bench-suite" / "src" / "pillar.rs"
    build_artifact = tmp_path / "benchmarks" / "target" / "debug" / "build" / "generated.rs"
    for p in (crate_bench, standalone_bench, build_artifact):
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("fn main() {}\n", encoding="utf-8")

    discovered = {p.relative_to(tmp_path).as_posix() for p in _discover_rust_bench_files(tmp_path)}
    assert "core/rust/crates/demo-kernels/benches/demo_bench.rs" in discovered
    assert "benchmarks/crates/aegis-bench-suite/src/pillar.rs" in discovered
    assert "benchmarks/target/debug/build/generated.rs" not in discovered


def test_aese_inventory_covers_crate_benches_and_benchmarks_workspace() -> None:
    assert _scope_for("core/rust/crates/aegis-accel-kernels/benches/accel_bench.rs") == (
        "RUST_BENCHMARK",
        "core/rust/crates/*/benches",
    )
    assert _scope_for("aegis-plugins/aegis-search-sdk/benches/search_bench.rs") == (
        "RUST_BENCHMARK",
        "aegis-plugins/*/benches",
    )
    assert _scope_for("benchmarks/crates/aegis-bench-suite/src/main.rs") == (
        "RUST_BENCHMARK",
        "benchmarks",
    )

    inventory = build_inventory()
    paths = {str(item["path"]) for item in inventory["items"]}
    assert "core/rust/crates/aegis-accel-kernels/benches/accel_bench.rs" in paths
    assert "aegis-plugins/aegis-search-sdk/benches/search_bench.rs" in paths
    assert inventory["missing_scopes"] == []


def test_partial_buffer_touch_rejected_for_large_buffers_and_allowed_for_full_page_or_small() -> None:
    bad_py = textwrap.dedent("""
    import time
    from core.python.bridge_mmap import MmapBridgeFrame

    PAYLOAD_SIZE = 16 * 1024 * 1024

    def bench(path):
        t0 = time.perf_counter_ns()
        with MmapBridgeFrame(path) as bridge:
            view = bridge.payload_view()
            try:
                chk = view[0] ^ view[-1]
            finally:
                view.release()
        return time.perf_counter_ns() - t0, chk
    """)
    assert "PYTHON_PARTIAL_BUFFER_TOUCH" in {f.rule_id for f in lint_python_benchmark_source(bad_py)}

    bad_single_byte_py = textwrap.dedent("""
    import mmap, time
    from core.python.aegis.native import native_module

    SIZE = 65_536

    def bench(payload):
        t0 = time.perf_counter_ns()
        native_module().aegis_hot_hash(payload)
        region = mmap.mmap(-1, SIZE)
        try:
            view = memoryview(region)
            _ = view[0]
            view.release()
        finally:
            region.close()
        return time.perf_counter_ns() - t0
    """)
    assert "PYTHON_PARTIAL_BUFFER_TOUCH" in {f.rule_id for f in lint_python_benchmark_source(bad_single_byte_py)}

    good_full_page_py = textwrap.dedent("""
    import time
    from core.python.bridge_mmap import MmapBridgeFrame

    PAYLOAD_SIZE = 16 * 1024 * 1024

    def bench(path):
        t0 = time.perf_counter_ns()
        with MmapBridgeFrame(path) as bridge:
            view = bridge.payload_view()
            try:
                chk = 0
                for offset in range(0, len(view), 4096):
                    chk ^= view[offset]
                chk ^= view[-1]
            finally:
                view.release()
        return time.perf_counter_ns() - t0, chk
    """)
    assert lint_python_benchmark_source(good_full_page_py) == []

    small_buf_py = textwrap.dedent("""
    import time
    from core.python.bridge_mmap import MmapBridgeFrame

    PAYLOAD_SIZE = 2048

    def bench(path):
        t0 = time.perf_counter_ns()
        with MmapBridgeFrame(path) as bridge:
            view = bridge.payload_view()
            try:
                chk = view[0] ^ view[-1]
            finally:
                view.release()
        return time.perf_counter_ns() - t0, chk
    """)
    assert lint_python_benchmark_source(small_buf_py) == []

    bad_rust = """
    fn bench_partial(c: &mut Criterion) {
        let mut group = c.benchmark_group("mmap");
        group.sample_size(100);
        let buf = vec![7u8; 16 * 1024 * 1024];
        group.bench_function("cheat", |b| {
            b.iter(|| {
                let chk = buf[0] ^ buf[buf.len() - 1];
                black_box(chk)
            })
        });
    }
    """
    for prefer_native in (True, False):
        rules = {f.rule_id for f in lint_rust_bench_source(bad_rust, path="benches/p.rs", prefer_native=prefer_native)}
        assert "RUST_PARTIAL_BUFFER_TOUCH" in rules

    good_rust = """
    fn bench_full_page(c: &mut Criterion) {
        let mut group = c.benchmark_group("mmap");
        group.sample_size(100);
        let buf = vec![7u8; 16 * 1024 * 1024];
        group.bench_function("full_page", |b| {
            b.iter(|| {
                let mut acc = 0u8;
                for idx in (0..buf.len()).step_by(4096) {
                    acc ^= buf[idx];
                }
                black_box(acc)
            })
        });
    }
    """
    assert lint_rust_bench_source(good_rust, path="benches/ok.rs", prefer_native=False) == []


def test_host_path_in_receipt_rejected_statically_and_dynamically() -> None:
    win_root = "C:" + "\\Us" + "ers\\"
    mac_root = "/Us" + "ers/"
    lin_root = "/ho" + "me/"
    for bad_src in (
        f'REPORT = {{"path": r"{win_root}alice\\receipt.json"}}\n',
        f'REPORT = {{"path": "{mac_root}alice/receipt.json"}}\n',
        f'REPORT = {{"path": "{lin_root}ubuntu/receipt.json"}}\n',
        'def emit(native):\n    return {"native_module_path": getattr(native, "__file__", "unknown")}\n',
    ):
        rules = {f.rule_id for f in lint_python_benchmark_source(bad_src, path="scripts/leak.py")}
        assert "PYTHON_HOST_PATH_IN_RECEIPT" in rules, bad_src

    clean_py = textwrap.dedent("""
    import re
    _PAT = re.compile(r"(?:[A-Za-z]:[\\\\/]|/(?:Users|home)/)")
    REPORT = {"url": "https://example.invalid/v1", "path": "target/bench/out.json"}
    """)
    assert lint_python_benchmark_source(clean_py, path="scripts/clean_receipt.py") == []

    bad_rust = f'fn emit() -> &\'static str {{ "{mac_root}alice/bench_receipt.json" }}\n'
    assert "RUST_HOST_PATH_IN_RECEIPT" in {
        f.rule_id for f in lint_rust_bench_source(bad_rust, path="benches/leak.rs", prefer_native=False)
    }

    sanitizer_rust = (
        'fn verify_zero_host_paths(text: &str) -> bool {\n'
        '    !text.contains("/Users/") && !text.contains("C:\\\\Users\\\\")\n'
        '}\n'
    )
    assert lint_rust_bench_source(sanitizer_rust, path="benches/san.rs", prefer_native=False) == []

    leaky_receipt = {
        "ok": True,
        "meta": {
            "win": f"{win_root}alice\\a.json",
            "mac": f"{mac_root}alice/b.json",
            "linux": f"{lin_root}ci/c.json",
        },
    }
    leak_findings = lint_receipt_host_paths(leaky_receipt, path="receipt.json")
    assert len(leak_findings) == 3
    assert {f.rule_id for f in leak_findings} == {"RECEIPT_HOST_PATH_LEAK"}

    clean_receipt = {
        "ok": True,
        "meta": {"rel": "target/aegis/report.json", "url": "https://openrouter.ai/api/v1"},
    }
    assert lint_receipt_host_paths(clean_receipt, path="receipt.json") == []
