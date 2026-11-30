from pathlib import Path
import shutil

from aegis_cognition.verification.adapters import AdapterRegistry, NodeAdapter
from aegis_cognition.verification.discovery import inspect_project
from aegis_cognition.verification.execution import build_local_verification_commands, run_local_verification_command


def test_supported_language_inventory_promotes_to_manifest_driven_l2_l3() -> None:
    registry = AdapterRegistry()
    descriptors = registry.detect(languages=("python", "rust"), frameworks=("pytest", "cargo"))
    assert {descriptor.name for descriptor in descriptors} == {"python-pytest", "rust-cargo"}
    assert all(descriptor.level in {"L2", "L3"} for descriptor in descriptors)
    assert all(registry.capabilities(descriptor).structured_discovery for descriptor in descriptors)
    assert all(registry.capabilities(descriptor).structured_results for descriptor in descriptors)


def test_nine_ecosystem_adapters_detect_external_manifest_roots(tmp_path: Path) -> None:
    go_repo = tmp_path / "go_svc"
    go_repo.mkdir()
    (go_repo / "go.mod").write_text("module example.com/svc\n\ngo 1.22\n", encoding="utf-8")
    (go_repo / "svc_test.go").write_text("package svc\n", encoding="utf-8")

    registry = AdapterRegistry()
    detected = registry.detect_for_root(go_repo)
    assert [d.name for d in detected] == ["go-test"]
    assert detected[0].level == "L3"


def test_unknown_project_falls_back_to_custom_bounded_adapter() -> None:
    registry = AdapterRegistry()
    descriptors = registry.detect(languages=(), frameworks=())
    assert descriptors[0].name == "custom"
    assert registry.capabilities(descriptors[0]).level == "L1"
    report = registry.capability_report()
    assert report["custom"]["level"] == "L1"
    assert report["python-pytest"]["level"] == "L3"
    assert report["cpp-ctest"]["level"] == "L2"


def test_node_adapter_is_deduplicated_and_separates_node_test_from_vitest(tmp_path: Path) -> None:
    registry = AdapterRegistry()
    assert [d.name for d in registry.descriptors()].count("typescript-node") == 1
    assert "javascript-node" not in registry.capability_report()

    vitest_repo = tmp_path / "vitest_app"
    (vitest_repo / "test").mkdir(parents=True)
    (vitest_repo / "package.json").write_text(
        '{"name":"vapp","devDependencies":{"vitest":"^2.0.0"}}\n', encoding="utf-8"
    )
    (vitest_repo / "test" / "unit.test.ts").write_text("test('ok', () => {});\n", encoding="utf-8")

    detected = registry.detect_for_root(vitest_repo)
    assert [d.name for d in detected] == ["typescript-node"]

    cmds_no_nm = NodeAdapter().plan_commands(vitest_repo)
    assert len(cmds_no_nm) == 1
    assert cmds_no_nm[0].executable == "npx"
    assert "npx" not in cmds_no_nm[0].argv
    assert "vitest" in cmds_no_nm[0].argv

    local_vitest = vitest_repo / "node_modules" / "vitest" / "vitest.mjs"
    local_vitest.parent.mkdir(parents=True)
    local_vitest.write_text("// stub vitest entrypoint\n", encoding="utf-8")
    cmds_with_nm = NodeAdapter().plan_commands(vitest_repo)
    assert len(cmds_with_nm) == 1
    assert cmds_with_nm[0].executable == "node"
    assert cmds_with_nm[0].argv[0] == "node_modules/vitest/vitest.mjs"

    desktop_root = Path(__file__).resolve().parents[1] / "desktop"
    if desktop_root.is_dir() and shutil.which("node") is not None:
        desktop_detected = registry.detect_for_root(desktop_root)
        assert [d.name for d in desktop_detected].count("typescript-node") == 1
        assert "javascript-node" not in {d.name for d in desktop_detected}
        desktop_cmds = build_local_verification_commands(inspect_project(desktop_root))
        node_cmds = [cmd for cmd in desktop_cmds if cmd.adapter == "typescript-node"]
        assert node_cmds
        assert not any(Path(cmd.executable).stem.lower() == "node" and cmd.argv[:1] == ("npx",) for cmd in node_cmds)
        mjs_cmd = next(cmd for cmd in node_cmds if cmd.argv[:1] == ("--test",))
        res = run_local_verification_command(mjs_cmd.as_dict())
        assert res["status"] == "PASS"
        assert int(res["discovered"]) > 0
        assert int(res["passed"]) == int(res["discovered"])
