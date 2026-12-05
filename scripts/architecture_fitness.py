"""Small, dependency-free architecture drift gate for the repository."""

from __future__ import annotations

import ast
import json
import re
import tomllib
from pathlib import Path

from generate_capability_ownership import build_ownership_payload, render_markdown
from rust_toolchain import derived_minimum, read_channel

ROOT = Path(__file__).resolve().parents[1]


def read(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def toml(path: str) -> dict:
    return tomllib.loads(read(path))


def check(name: str, condition: bool, detail: str) -> dict[str, object]:
    return {"name": name, "ok": condition, "detail": detail if not condition else "ok"}


def _strip_html_comments(markdown: str) -> str:
    segments: list[str] = []
    cursor = 0
    while True:
        opening = markdown.find("<!--", cursor)
        if opening < 0:
            segments.append(markdown[cursor:])
            return "".join(segments)
        closing = markdown.find("-->", opening + 4)
        if closing < 0:
            segments.append(markdown[cursor:opening])
            return "".join(segments)
        segments.append(markdown[cursor:opening])
        cursor = closing + 3


def adr_has_required_sections(markdown: str) -> bool:
    required_topics = {"migration", "security", "performance", "operations", "rollback"}
    sections: list[tuple[set[str], str]] = []
    heading: set[str] | None = None
    body: list[str] = []
    markdown = _strip_html_comments(markdown)
    fence: str | None = None

    for line in markdown.splitlines():
        fence_match = re.match(r"^\s*(`{3,}|~{3,})", line)
        if fence is not None:
            if fence_match and fence_match.group(1)[0] == fence[0] and len(fence_match.group(1)) >= len(fence):
                fence = None
            continue
        if fence_match:
            fence = fence_match.group(1)
            continue
        heading_match = re.match(r"^(#{2,3})\s+(.+)$", line)
        if heading_match:
            if heading is not None:
                sections.append((heading, "\n".join(body)))
            heading = set(re.findall(r"[a-z]+", heading_match.group(2).casefold()))
            body = []
        elif heading is not None:
            body.append(line)
    if heading is not None:
        sections.append((heading, "\n".join(body)))

    def has_documented_content(text: str) -> bool:
        normalized_lines = [re.sub(r"\W", "", line).casefold() for line in text.splitlines() if line.strip()]
        placeholders = {"todo", "tbd", "na", "none", "notdocumented", "notprovided", "notapplicable"}
        meaningful_lines = [
            line
            for line in normalized_lines
            if any(character.isalnum() for character in line)
            and line not in placeholders
            and not line.startswith(("todo", "tbd"))
        ]
        if not meaningful_lines:
            return False
        return len(text.strip()) > 20

    compound_decision = any(
        required_topics.issubset(topics) and has_documented_content(text) for topics, text in sections
    )
    individual_decision = all(
        any(topic in topics and has_documented_content(text) for topics, text in sections) for topic in required_topics
    )
    has_migration_decision = compound_decision or individual_decision
    has_evidence = any("evidence" in topics and has_documented_content(text) for topics, text in sections)
    return has_migration_decision and has_evidence


def _capability_ownership_ok() -> bool:
    json_path = ROOT / "docs" / "architecture" / "capability_ownership.json"
    md_path = ROOT / "docs" / "architecture" / "CAPABILITY_OWNERSHIP.md"
    if not json_path.is_file() or not md_path.is_file():
        return False
    try:
        expected = build_ownership_payload()
        expected_json = json.dumps(expected, indent=2, sort_keys=True) + "\n"
        expected_md = render_markdown(expected)
        return (
            json_path.read_text(encoding="utf-8") == expected_json
            and md_path.read_text(encoding="utf-8") == expected_md
            and expected["summary"]["unmapped_export_count"] == 0
            and expected["summary"]["duplicate_canonical_owner_count"] == 0
        )
    except Exception:
        return False


def _is_desktop_package(name: str) -> bool:
    return name == "desktop" or name.startswith("desktop.")


def _layer_import_direction_ok() -> bool:
    for path in (ROOT / "core" / "python").rglob("*.py"):
        if path.name == "tests.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if _is_desktop_package(alias.name):
                        return False
                    if alias.name.startswith("aegis_cognition") and alias.name != "aegis_cognition.aegis_nerve":
                        return False
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.level == 0 and _is_desktop_package(node.module):
                    return False
                if node.module == "aegis_cognition":
                    if any(alias.name != "aegis_nerve" for alias in node.names):
                        return False
                elif node.module.startswith("aegis_cognition.") and node.module != "aegis_cognition.aegis_nerve":
                    return False
    for path in (ROOT / "aegis_cognition").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                if any(_is_desktop_package(alias.name) for alias in node.names):
                    return False
            elif (
                isinstance(node, ast.ImportFrom)
                and node.module
                and node.level == 0
                and _is_desktop_package(node.module)
            ):
                return False
    return True


def main() -> int:
    root_project = toml("pyproject.toml")["project"]
    root_build = toml("pyproject.toml")["build-system"]
    maturin = toml("pyproject.toml").get("tool", {}).get("maturin", {})
    core_project = toml("core/python/pyproject.toml")["project"]
    rust_manifest = toml("core/rust/Cargo.toml")
    dependencies = rust_manifest["dependencies"]
    toolchain = toml("rust-toolchain.toml")["toolchain"]
    rust_channel = read_channel(ROOT)
    rust_minimum = derived_minimum(rust_channel)
    schema = json.loads(read("schemas/resource-contract-v1.json"))
    token_schema = json.loads(read("schemas/lease-token-v1.json"))
    workspace = toml("Cargo.toml")["workspace"]
    cargo_manifests = [ROOT / member / "Cargo.toml" for member in workspace["members"]]
    maturin_includes = {
        (entry.get("path"), entry.get("format")) for entry in maturin.get("include", []) if isinstance(entry, dict)
    }
    # The root package intentionally lists the two bridge package patterns
    # explicitly.  Accept that equivalent, narrower form as well as the
    # historical recursive glob; the narrower form avoids accidentally
    # packaging unrelated Python files under ``core``.
    bridge_included = ("core/**/*.py", "wheel") in maturin_includes or {
        ("core/python/*.py", "wheel"),
        ("core/python/aegis/*.py", "wheel"),
    }.issubset(maturin_includes)

    checks = [
        check(
            "python_policy_aligned",
            root_project["requires-python"] == ">=3.14,<3.16" and core_project["requires-python"] == ">=3.14,<3.16",
            "root and core Python policies must remain >=3.14,<3.16",
        ),
        check(
            "rust_toolchain_pinned",
            toolchain.get("channel") == rust_channel
            and {"rustfmt", "clippy"}.issubset(toolchain.get("components", []))
            and workspace.get("package", {}).get("rust-version") == rust_minimum,
            "rust-toolchain.toml is the exact source; Cargo must use its derived major.minor minimum",
        ),
        check(
            "rust_2024_workspace_resolver",
            workspace.get("resolver") == "3"
            and set(workspace.get("default-members", []))
            == {
                "core/rust",
                "core/rust/crates/aegis-graph-core",
                "core/rust/crates/aegis-accel-kernels",
                "core/rust/crates/aegis-wire-fec",
                "core/rust/crates/aegis-transport",
                "aegis-plugins/aegis-search-sdk",
                "aegis-plugins/aegis-browser",
                "aegis-plugins/aegis-sandbox",
                "aegis-plugins/aegis-skills",
                "aegis-plugins/aegis-evidence",
                "aegis-plugins/aegis-bench",
            },
            "Rust 2024 must use resolver 3 and production default-members must exclude POCs",
        ),
        check(
            "native_boundary_versions",
            dependencies.get("pyo3", {}).get("version") == "0.29.2"
            and (
                dependencies.get("wasmtime", {}).get("version")
                if isinstance(dependencies.get("wasmtime"), dict)
                else dependencies.get("wasmtime")
            )
            in {"50.0.4", "=50.0.4"},
            "PyO3 0.29.2 and Wasmtime 50.0.4 are the approved native boundary versions",
        ),
        check(
            "resource_runtime_modules",
            all(
                (ROOT / path).exists()
                for path in (
                    "core/rust/src/resource.rs",
                    "core/rust/src/runtime.rs",
                    "core/rust/src/execution.rs",
                    "core/rust/src/resource_platform.rs",
                    "aegis_cognition/runtime.py",
                )
            ),
            "resource and runtime contract modules must exist",
        ),
        check(
            "resource_runtime_acceptance_surfaces",
            all(
                marker in read(path)
                for path, marker in (
                    ("core/rust/src/resource.rs", "pub fn capacity_feedback"),
                    ("core/rust/src/runtime.rs", "pub fn drain_queued"),
                    ("core/rust/src/runtime.rs", "pub fn reap_expired"),
                    ("core/rust/src/execution.rs", "pub fn run_untrusted_process"),
                    ("core/rust/src/execution.rs", "pub trait AcceleratorExecutor"),
                    ("core/rust/src/ffi/runtime.rs", "pub fn aegis_resource_usage_sample"),
                )
            ),
            "resource feedback, queued admission, deadlines, process isolation, accelerator seams, and sampling must remain present",
        ),
        check(
            "maturin_native_packaging",
            root_build.get("build-backend") == "maturin"
            and root_build.get("requires") == ["maturin==1.14.1"]
            and maturin.get("module-name") == "aegis_cognition.aegis_nerve"
            and bridge_included,
            "the root wheel must use pinned maturin and include the bridge package",
        ),
        check(
            "rust_2024_workspace",
            all('edition = "2024"' in path.read_text(encoding="utf-8") for path in cargo_manifests),
            "every workspace Cargo package must use edition 2024",
        ),
        check(
            "resource_schema_versioned",
            schema.get("$id") == "https://aegis-cognition.ai/schemas/resource-contract-v1.json"
            and schema.get("properties", {}).get("schema", {}).get("const") == "aegis-resource-contract-v1",
            "resource schema must retain its versioned identity",
        ),
        check(
            "lease_token_schema_versioned",
            token_schema.get("$id", "").endswith("lease-token-v1.json")
            and token_schema.get("properties", {}).get("schema", {}).get("const") == "aegis-resource-lease-token-v1",
            "lease completion must use a versioned opaque token schema",
        ),
        check(
            "no_native_cpu_targeting",
            all("target-cpu=native" not in path.read_text(encoding="utf-8").lower() for path in cargo_manifests),
            "portable builds must not silently require host-specific CPU features",
        ),
        check("uv_lock_present", (ROOT / "uv.lock").is_file(), "uv.lock must be committed"),
        check(
            "traceability_matrix",
            all(
                marker in read("docs/architecture/GT96_TRACEABILITY.md")
                for marker in ("GT96-001", "GT96-012", "GT96-014", "GT96-024", "GT96-033", "AESE-001")
            ),
            "architecture requirements must map to implementation and evidence",
        ),
        check(
            "standards_and_evidence_docs",
            all(
                (ROOT / path).is_file()
                for path in (
                    "docs/architecture/STANDARDS_APPLICABILITY.md",
                    "docs/architecture/TESTING_AND_EVIDENCE.md",
                    "docs/architecture/SECURITY_AND_OPERATIONS.md",
                )
            ),
            "standards applicability, test process, and security/operations scope must be durable",
        ),
        check(
            "contract_inventory",
            (ROOT / "docs/architecture/CONTRACT_INVENTORY.md").is_file()
            and all(
                marker in read("docs/architecture/CONTRACT_INVENTORY.md")
                for marker in (
                    "aegis-resource-contract-v1",
                    "aegis-resource-lease-token-v1",
                    "aegis-runtime-admission-v1",
                    "aegis-runtime-telemetry-v1",
                )
            ),
            "persisted formats and the coarse FFI surface must be inventoried",
        ),
        check(
            "telemetry_contract",
            json.loads(read("schemas/runtime-telemetry-v1.json")).get("$id", "").endswith("runtime-telemetry-v1.json")
            and (ROOT / "core/rust/src/telemetry.rs").exists(),
            "runtime telemetry must have a versioned schema and Rust facade",
        ),
        check(
            "secret_scan_gate",
            (ROOT / "scripts/secret_scan.py").is_file(),
            "tracked-source secret scan must be available to CI",
        ),
        check(
            "release_evidence_gate",
            (ROOT / "scripts/release_evidence.py").is_file()
            and (ROOT / ".github/workflows/release.yml").is_file()
            and "attest-build-provenance" in read(".github/workflows/release.yml"),
            "release artifacts must have reproducible hash/SBOM evidence and a provenance-attestation path",
        ),
        check(
            "adr_evidence_fields",
            all(
                adr_has_required_sections(path.read_text(encoding="utf-8"))
                for path in (ROOT / "docs" / "adr").glob("ADR-*.md")
            ),
            "every ADR must populate migration/security/performance/operations/rollback and evidence sections",
        ),
        check(
            "benchmark_claims_are_labeled",
            "69x faster" not in read("README.md") and "All benchmarks verified" not in read("README.md"),
            "README must not present stale benchmark numbers as current proof",
        ),
        check(
            "canonical_python_boundaries",
            "sys.path.insert" not in read("aegis_cognition/agent.py")
            and "sys.path.insert" not in read("aegis_cognition/rag.py")
            and (ROOT / "aegis_cognition/application.py").is_file()
            and (ROOT / "aegis_cognition/config.py").is_file()
            and (ROOT / "aegis_cognition/infrastructure.py").is_file(),
            "canonical Agent must use explicit application/config/infrastructure boundaries",
        ),
        check(
            "gateway_responsibilities_split",
            all(
                (ROOT / path).is_file()
                for path in (
                    "core/python/aegis/contracts.py",
                    "core/python/aegis/provider.py",
                    "core/python/aegis/evidence.py",
                    "core/python/aegis/learning.py",
                )
            )
            and len(read("core/python/aegis_adapter.py").splitlines()) <= 700
            and "class LearningManager" not in read("core/python/aegis_adapter.py")
            and "async def _invoke_with_provider_route" not in read("core/python/aegis_adapter.py")
            and "def commit_hot_evidence(" not in read("core/python/aegis_adapter.py"),
            "gateway DTOs, provider policy, evidence, and learning must stay outside the facade",
        ),
        check(
            "legacy_subtree_is_reference_only",
            not (ROOT / "AEGIS-COGNITION").exists()
            and not (ROOT / "core/rust/AEGIS-COGNITION").exists()
            and (ROOT / "docs/archive/legacy/ownership.md").is_file(),
            "historical copies belong in docs/archive/legacy; nested project trees must stay absent",
        ),
        check(
            "capability_ownership_verified",
            _capability_ownership_ok(),
            "docs/architecture/capability_ownership.json and CAPABILITY_OWNERSHIP.md must map 100% of public exports without drift",
        ),
        check(
            "operator_api_single_server",
            "def serve_operator_evidence_api(" in read("core/python/operator_api.py")
            and "def create_app(" not in read("core/python/operator_api.py")
            and "starlette" not in read("core/python/operator_api.py"),
            "Operator Evidence API must have a single HTTP server implementation (ThreadingHTTPServer)",
        ),
        check(
            "layer_import_direction",
            _layer_import_direction_ok(),
            "core/python must not import L2 aegis_cognition SDK modules (except aegis_nerve), and neither may import desktop",
        ),
        check(
            "deduplication_and_boundary_adrs",
            all(
                (ROOT / path).is_file()
                for path in (
                    "docs/adr/ADR-022-operator-api-single-server.md",
                    "docs/adr/ADR-023-execution-boundary.md",
                    "docs/adr/ADR-024-lab-authority-boundary.md",
                )
            ),
            "ADR-022, ADR-023, and ADR-024 must govern the Operator API, Execution, and Lab boundaries",
        ),
    ]

    report = {"overall_ok": all(item["ok"] for item in checks), "checks": checks}
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["overall_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
