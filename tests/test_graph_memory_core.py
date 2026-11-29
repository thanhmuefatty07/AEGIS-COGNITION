"""Integration tests for Pillar 2 Graph Memory Core (Stack A + Stack B + ContextCompiler + RAG)."""

from __future__ import annotations

import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from aegis_cognition.hypergraph import (
    build_workspace_hypergraph,
    refresh_workspace_hypergraph,
)
from aegis_cognition.rag import RAGManager
from core.python.aegis.code_intelligence import (
    SourceFileReadError,
    SourceMapper,
    build_compact_skeleton,
    build_repository_map,
)
from core.python.aegis.context_compiler import ContextCompiler
from core.python.aegis.learning import MemoryFileRelation


def _init_git_repo(root: Path) -> None:
    subprocess.run(["git", "-C", str(root), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True, capture_output=True
    )


def test_build_workspace_hypergraph_reuses_source_mapper_and_closes_desktop_zero_nodes_defect(tmp_path: Path) -> None:
    (tmp_path / ".gitignore").write_text("ignored/\n.env\n", encoding="utf-8")
    (tmp_path / "ignored").mkdir()
    (tmp_path / "ignored" / "secret.py").write_text("def ignored_secret():\n    return 99\n", encoding="utf-8")
    (tmp_path / ".env").write_text("SECRET_TOKEN=fixture_value\n", encoding="utf-8")

    (tmp_path / "desktop" / "src").mkdir(parents=True)
    (tmp_path / "desktop" / "src" / "App.tsx").write_text(
        "\n".join(
            (
                'import { invoke } from "@tauri-apps/api/core";',
                "export function MetricsView() {",
                "    const localCounter = 1;",
                '    return invoke("fetch_desktop_metrics", { n: localCounter });',
                "}",
            )
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "desktop" / "src-tauri" / "src").mkdir(parents=True)
    (tmp_path / "desktop" / "src-tauri" / "src" / "main.rs").write_text(
        "\n".join(
            (
                "#[tauri::command]",
                "pub fn fetch_desktop_metrics(n: usize) -> usize { n + 1 }",
            )
        )
        + "\n",
        encoding="utf-8",
    )
    _init_git_repo(tmp_path)

    # Indexing root or `desktop/` subdirectory directly MUST never return 0 nodes
    desktop_hg = build_workspace_hypergraph(tmp_path / "desktop")
    expected_rev = SourceMapper(tmp_path / "desktop").snapshot().revision
    assert desktop_hg.source_revision == expected_rev
    assert len(desktop_hg.nodes) >= 4
    labels = {n.label for n in desktop_hg.nodes.values()}
    assert {"MetricsView", "fetch_desktop_metrics"}.issubset(labels)
    assert "localCounter" not in labels
    assert any(
        e.relation == "calls_tauri_seam"
        and e.source_location
        and e.source_location.startswith("src/App.tsx:")
        and e.source_revision == expected_rev
        for e in desktop_hg.hyperedges.values()
    )

    root_hg = build_workspace_hypergraph(tmp_path)
    root_labels = {n.label for n in root_hg.nodes.values()}
    assert "ignored_secret" not in root_labels


def test_edit_rename_delete_and_permission_invalidation_stop_stale_hits(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "core_mod.py").write_text(
        "\n".join(
            (
                "def legacy_token_gate() -> bool:",
                "    return False",
                "",
                "def stable_verifier() -> int:",
                "    return 1",
            )
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "pkg" / "rename_src.py").write_text("def migrated_alpha():\n    return 1\n", encoding="utf-8")
    (tmp_path / "pkg" / "delete_me.py").write_text("def deleted_omega():\n    return 2\n", encoding="utf-8")
    (tmp_path / "pkg" / "restricted.py").write_text("def secret_restricted_op():\n    return 3\n", encoding="utf-8")
    _init_git_repo(tmp_path)

    eng = build_workspace_hypergraph(tmp_path)
    rev_before = eng.source_revision
    stable_id = next(nid for nid, n in eng.nodes.items() if n.kind == "symbol" and n.label == "stable_verifier")
    eng.record_reflect(stable_id, supporting=True, observed_at_ms=1_700_000_000_000)
    eng.record_reflect(stable_id, supporting=True, observed_at_ms=1_700_000_000_100)

    for q in ("legacy_token_gate", "migrated_alpha", "deleted_omega", "secret_restricted_op"):
        hits = eng.analyze(query=q, deduplicate=False, cluster_leiden=False, prefer_native=False)["retrieval_hits"]
        assert any(h["label"] == q for h in hits), f"missing initial hit for {q}"

    # 1. Edit (remove `legacy_token_gate`, modify `stable_verifier` fingerprint)
    (tmp_path / "pkg" / "core_mod.py").write_text(
        "\n".join(
            (
                "def modern_token_gate() -> bool:",
                "    return True",
                "",
                "def stable_verifier() -> int:",
                "    return 42",
            )
        )
        + "\n",
        encoding="utf-8",
    )
    # 2. Rename
    (tmp_path / "pkg" / "rename_src.py").rename(tmp_path / "pkg" / "rename_dst.py")
    # 3. Delete
    (tmp_path / "pkg" / "delete_me.py").unlink()
    # 4. Permission / containment invalidation on `restricted.py`
    import core.python.aegis.code_intelligence as ci_mod
    import aegis_cognition.hypergraph as hg_mod

    orig_reader = ci_mod.read_file_beneath_root

    def _deny_restricted_read(root_arg, rel_arg: str, *, max_bytes: int):
        if rel_arg == "pkg/restricted.py":
            raise SourceFileReadError("stat_error", "permission denied")
        return orig_reader(root_arg, rel_arg, max_bytes=max_bytes)

    monkeypatch.setattr(ci_mod, "read_file_beneath_root", _deny_restricted_read)
    monkeypatch.setattr(hg_mod, "read_file_beneath_root", _deny_restricted_read)

    refresh_workspace_hypergraph(eng, tmp_path)
    assert eng.source_revision != rev_before

    for stale_q in ("legacy_token_gate", "deleted_omega", "secret_restricted_op"):
        stale_hits = eng.analyze(query=stale_q, deduplicate=False, cluster_leiden=False, prefer_native=False)[
            "retrieval_hits"
        ]
        assert not any(h["label"] == stale_q for h in stale_hits), f"stale symbol leaked: {stale_q}"

    modern_res = eng.analyze(
        query="modern_token_gate",
        changed_paths=("pkg/rename_src.py",),
        deduplicate=False,
        cluster_leiden=False,
        prefer_native=False,
    )
    assert any(h["label"] == "modern_token_gate" for h in modern_res["retrieval_hits"])
    assert modern_res["affected_nodes"] == []
    assert any(n.source_file == "pkg/rename_dst.py" and n.label == "migrated_alpha" for n in eng.nodes.values())

    new_stable_id = next(nid for nid, n in eng.nodes.items() if n.kind == "symbol" and n.label == "stable_verifier")
    assert eng.evaluate_reflect(new_stable_id, now_ms=1_700_000_000_200).disposition == "STALE_CODE_FINGERPRINT"


def test_end_to_end_pillar2_skeleton_context_compiler_and_rag(tmp_path: Path) -> None:
    (tmp_path / "router.rs").write_text(
        "pub fn route_request<'a>(path: &'a str) -> usize {\n    path.len()\n}\n",
        encoding="utf-8",
    )
    snap = SourceMapper(tmp_path).snapshot()
    assert snap.files[0].extraction_status == "EXTRACTED"
    standard = build_repository_map(snap, query="route_request", token_budget=1024)
    skeleton = build_compact_skeleton(snap, query="route_request", token_budget=1024)
    assert "@sym:function:route_request@L1-L3" in skeleton.rendered
    assert skeleton.token_count < standard.token_count

    class _MockLearning:
        def read_session_record_scoped(self, *_a, **_kw):
            return None

    memories = []
    relations = []
    for i in range(1, 12):
        mid = f"0x{50 + i:x}"
        memories.append(
            SimpleNamespace(
                memory_id=mid,
                owner_id="local-profile",
                scope_kind="USER_PRIVATE",
                lifecycle="ACTIVE",
                validation="ACCEPTED",
                revision=1,
                observed_at_ms=1_700_000_000_000 + i,
                content_hash="memhash",
                content=f"verified architectural note {i}",
                relevance_score=0.9,
            )
        )
        relations.append(
            MemoryFileRelation(
                relation_id=f"0x{250 + i:x}",
                memory_id=mid,
                scope_kind="USER_PRIVATE",
                project_id="project:ext",
                relative_path=f"src/file_{i}.py",
                source_revision="r1",
                source_content_hash=f"{i:064x}",
                memory_revision=1,
                memory_content_hash="memhash",
                created_at_ms=i,
                memory_lifecycle="ACTIVE",
                memory_validation="ACCEPTED",
                memory_content_current=True,
            )
        )
    compiled = ContextCompiler(_MockLearning(), token_budget=4096).compile(
        "architectural note", [], active_memories=memories, verified_file_relations=relations
    )
    assert len(compiled.items) == 11

    rag_mgr = Mock()
    rag_mgr.search_past.return_value = SimpleNamespace(
        results=(SimpleNamespace(evidence_ref_hash="deadbeef", segment_id=1, score=0.9, tier="HotRam"),)
    )
    report = RAGManager(learning_manager=rag_mgr).retrieve_and_format("architectural note")
    assert "Data sources:" in report
    assert "Retrieval method:" in report


def test_tauri_seam_generics_arrows_class_and_object_methods(tmp_path: Path) -> None:
    (tmp_path / "src-tauri" / "src").mkdir(parents=True)
    (tmp_path / "src-tauri" / "src" / "main.rs").write_text(
        "\n".join(
            (
                "#[tauri::command]",
                "pub fn cmd_generic() -> Result<String, String> { Ok(String::new()) }",
                "#[tauri::command]",
                "pub fn cmd_concise_arrow() -> Result<String, String> { Ok(String::new()) }",
                "#[tauri::command]",
                "pub fn cmd_class_method() -> Result<String, String> { Ok(String::new()) }",
                "#[tauri::command]",
                "pub fn cmd_obj_method() -> Result<String, String> { Ok(String::new()) }",
                "#[tauri::command]",
                "pub fn cmd_obj_arrow() -> Result<String, String> { Ok(String::new()) }",
            )
        )
        + "\n",
        encoding="utf-8",
    )
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "src" / "seams.ts").write_text(
        "\n".join(
            (
                "export const runGenericArrow = async <T>(x: T): Promise<Record<string, unknown>> => {",
                '  return await invoke<Record<string, unknown>>("cmd_generic", { x });',
                "};",
                'export const runConciseArrow = (): Promise<string | null> => invoke<string | null>("cmd_concise_arrow");',
                "export class SeamClient {",
                "  async sendClassCall(): Promise<string> {",
                '    return await invoke<string>("cmd_class_method");',
                "  }",
                "}",
                "export const seamApi = {",
                "  async invokeMethod(): Promise<string> {",
                '    return await invoke<string>("cmd_obj_method");',
                "  },",
                '  invokeArrowProp: async (): Promise<string> => await invoke<string>("cmd_obj_arrow"),',
                "};",
            )
        )
        + "\n",
        encoding="utf-8",
    )
    eng = build_workspace_hypergraph(tmp_path)
    tauri_pairs = {
        (eng.nodes[e.sources[0]].label, eng.nodes[e.targets[0]].label)
        for e in eng.hyperedges.values()
        if e.relation == "calls_tauri_seam"
    }
    assert {
        ("runGenericArrow", "cmd_generic"),
        ("runConciseArrow", "cmd_concise_arrow"),
        ("sendClassCall", "cmd_class_method"),
        ("invokeMethod", "cmd_obj_method"),
        ("invokeArrowProp", "cmd_obj_arrow"),
    }.issubset(tauri_pairs)


def test_real_desktop_and_aegis_repo_extract_tauri_and_pyo3_seams() -> None:
    repo_root = Path(__file__).resolve().parents[1]
    desktop_root = repo_root / "desktop"
    desktop_eng = build_workspace_hypergraph(desktop_root)
    desktop_tauri = {
        (desktop_eng.nodes[e.sources[0]].label, desktop_eng.nodes[e.targets[0]].label, e.source_location)
        for e in desktop_eng.hyperedges.values()
        if e.relation == "calls_tauri_seam"
    }
    assert len(desktop_tauri) >= 4
    linked_cmds = {cmd for _, cmd, _ in desktop_tauri}
    assert {"approve_workspace_path", "pick_workspace", "pick_and_import_skill", "desktop_request"}.issubset(
        linked_cmds
    )

    pyo3_eng = build_workspace_hypergraph(
        repo_root,
        include_globs=(
            "core/rust/src/ffi.rs",
            "core/rust/src/ffi/*.rs",
            "core/python/aegis/connections.py",
            "core/python/aegis/learning.py",
            "core/python/aegis/evidence.py",
            "aegis_cognition/hypergraph.py",
            "aegis_cognition/extensions.py",
        ),
    )
    pyo3_pairs = {
        (pyo3_eng.nodes[e.sources[0]].label, pyo3_eng.nodes[e.targets[0]].label)
        for e in pyo3_eng.hyperedges.values()
        if e.relation == "calls_pyo3_seam"
    }
    assert len(pyo3_pairs) >= 10
    linked_exports = {fn for _, fn in pyo3_pairs}
    # Direct attribute calls (`aegis_nerve.*`), `self._native.*`, `getattr(self._native, ...)`, and >180-char signature attrs
    assert {
        "aegis_hypergraph_analyze_json",
        "aegis_hot_commit",
        "aegis_capture_memory",
        "aegis_record_memory_reflection",
        "aegis_grant_connection_egress",
    }.issubset(linked_exports)
    assert not any(fn == "call" for _, fn in pyo3_pairs)
