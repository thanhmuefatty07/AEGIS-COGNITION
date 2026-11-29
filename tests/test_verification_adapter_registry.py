from pathlib import Path

from aegis_cognition.verification.adapters import AdapterRegistry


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
