"""Passive project discovery for the AESE control plane."""

from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path
from collections.abc import Iterable

from .contracts import ProjectProfile, UNKNOWN, canonical_hash


_IGNORED_DIRECTORIES = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "target",
    "__pycache__",
    ".local",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
}
_MAX_FILES = 20_000
_MAX_FINGERPRINT_BYTES = 4 * 1024 * 1024


def _safe_relative(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def _iter_files(root: Path) -> Iterable[Path]:
    count = 0
    for current, directories, files in os.walk(root, followlinks=False):
        directories[:] = sorted(directory for directory in directories if directory not in _IGNORED_DIRECTORIES)
        for filename in sorted(files):
            count += 1
            if count > _MAX_FILES:
                return
            path = Path(current) / filename
            if not path.is_symlink():
                yield path


def _git_toplevel(root: Path) -> Path | None:
    try:
        top = subprocess.run(
            ("git", "rev-parse", "--show-toplevel"),
            cwd=root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="surrogateescape",
            timeout=2.0,
            check=False,
        )
    except OSError, subprocess.SubprocessError:
        return None
    if top.returncode != 0 or not top.stdout.strip():
        return None
    return Path(top.stdout.strip()).resolve()


def _source_revision(root: Path, files: tuple[Path, ...]) -> tuple[str, bool]:
    try:
        result = subprocess.run(
            ("git", "rev-parse", "--verify", "HEAD"),
            cwd=root,
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if result.returncode == 0 and result.stdout.strip():
            head = result.stdout.strip()
            git_root = _git_toplevel(root) or root.resolve()
            status = subprocess.run(
                ("git", "-c", "core.quotePath=false", "status", "--porcelain=v1", "-z", "--untracked-files=all"),
                cwd=root,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="surrogateescape",
                timeout=2.0,
                check=False,
            )
            if status.returncode != 0:
                return UNKNOWN, True
            if not status.stdout:
                return head, False
            fingerprint = _dirty_workspace_fingerprint(git_root, status.stdout)
            if fingerprint is None:
                return UNKNOWN, True
            return f"{head}+WORKTREE:{fingerprint}", True
    except OSError, subprocess.SubprocessError:
        pass
    digest = hashlib.sha256()
    total = 0
    for path in files:
        try:
            data = path.read_bytes()
        except OSError:
            return UNKNOWN, True
        total += len(data)
        if total > _MAX_FINGERPRINT_BYTES:
            return UNKNOWN, True
        digest.update(_safe_relative(path, root).encode("utf-8"))
        digest.update(b"\0")
        digest.update(data)
        digest.update(b"\0")
    return f"WORKSPACE:{digest.hexdigest()}", True


def _status_entries(status: str) -> tuple[tuple[str, str, str | None], ...]:
    """Parse porcelain-v1 status output (`-z` NUL-delimited or line-delimited) into sorted entries."""

    entries: dict[str, tuple[str, str | None]] = {}
    if "\x00" in status:
        tokens = status.split("\x00")
        idx = 0
        while idx < len(tokens):
            token = tokens[idx]
            idx += 1
            if len(token) < 4:
                continue
            xy = token[:2]
            raw_path = token[3:]
            renamed_from: str | None = None
            if ("R" in xy or "C" in xy) and idx < len(tokens):
                old_raw = tokens[idx]
                idx += 1
                old_norm = old_raw.replace("\\", "/")
                if old_norm:
                    renamed_from = old_norm
            normalized = raw_path.replace("\\", "/")
            if normalized:
                entries[normalized] = (xy, renamed_from)
        return tuple((entries[path][0], path, entries[path][1]) for path in sorted(entries))

    for line in status.splitlines():
        if len(line) < 4:
            continue
        xy = line[:2]
        raw_path = line[3:]
        renamed_from = None
        if " -> " in raw_path:
            old_part, new_part = raw_path.rsplit(" -> ", 1)
            old_norm = old_part.strip().strip('"').replace("\\", "/")
            if old_norm:
                renamed_from = old_norm
            raw_path = new_part
        normalized = raw_path.strip().strip('"').replace("\\", "/")
        if normalized:
            entries[normalized] = (xy, renamed_from)
    return tuple((entries[path][0], path, entries[path][1]) for path in sorted(entries))


def _status_paths(status: str) -> tuple[str, ...]:
    return tuple(path for _, path, _ in _status_entries(status))


def _dirty_workspace_fingerprint(root: Path, status: str) -> str | None:
    """Hash the exact dirty, untracked, and deleted worktree entries so HEAD cannot certify changes."""

    entries = _status_entries(status)
    if not entries:
        return None
    resolved_root = root.resolve()
    digest = hashlib.sha256()
    total = 0
    for xy, relative, renamed_from in entries:
        raw_candidate = resolved_root / relative
        candidate = raw_candidate.resolve(strict=False)
        try:
            _safe_relative(candidate, resolved_root)
        except ValueError:
            return None
        if renamed_from is not None:
            digest.update(b"RENAMED_FROM\0")
            digest.update(renamed_from.encode("utf-8", errors="surrogatepass"))
            digest.update(b"\0")
        if raw_candidate.is_symlink():
            return None
        if not raw_candidate.exists():
            digest.update(b"DELETED\0")
            digest.update(xy.encode("ascii", errors="replace"))
            digest.update(b"\0")
            digest.update(relative.encode("utf-8", errors="surrogatepass"))
            digest.update(b"\0")
            continue
        if raw_candidate.is_dir():
            digest.update(b"DIR\0")
            digest.update(xy.encode("ascii", errors="replace"))
            digest.update(b"\0")
            digest.update(relative.encode("utf-8", errors="surrogatepass"))
            digest.update(b"\0")
            continue
        try:
            data = candidate.read_bytes()
        except FileNotFoundError:
            digest.update(b"DELETED\0")
            digest.update(xy.encode("ascii", errors="replace"))
            digest.update(b"\0")
            digest.update(relative.encode("utf-8", errors="surrogatepass"))
            digest.update(b"\0")
            continue
        except OSError:
            return None
        total += len(data)
        if total > _MAX_FINGERPRINT_BYTES:
            return None
        digest.update(b"FILE\0")
        digest.update(xy.encode("ascii", errors="replace"))
        digest.update(b"\0")
        digest.update(relative.encode("utf-8", errors="surrogatepass"))
        digest.update(b"\0")
        digest.update(str(len(data)).encode("ascii"))
        digest.update(b"\0")
        digest.update(data)
        digest.update(b"\0")
    return digest.hexdigest()


def workspace_change_paths(root: Path) -> tuple[str, ...]:
    """Return bounded git worktree paths for change interception."""

    resolved = root.expanduser().resolve()
    try:
        result = subprocess.run(
            ("git", "-c", "core.quotePath=false", "status", "--porcelain=v1", "-z", "--untracked-files=all"),
            cwd=resolved,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="surrogateescape",
            timeout=2.0,
            check=False,
        )
    except OSError, subprocess.SubprocessError:
        return ()
    if result.returncode != 0:
        return ()
    return _status_paths(result.stdout)


def _languages(files: tuple[Path, ...]) -> tuple[str, ...]:
    suffixes = {path.suffix.casefold() for path in files}
    names = {path.name for path in files}
    languages: set[str] = set()
    if ".py" in suffixes or bool({"pyproject.toml", "setup.py", "setup.cfg", "pytest.ini"} & names):
        languages.add("python")
    if ".rs" in suffixes or "Cargo.toml" in names:
        languages.add("rust")
    if suffixes & {".js", ".jsx", ".mjs", ".cjs"} or "package.json" in names:
        languages.add("javascript")
    if suffixes & {".ts", ".tsx", ".mts", ".cts"} or "tsconfig.json" in names:
        languages.add("typescript")
    if ".go" in suffixes or bool({"go.mod", "go.work"} & names):
        languages.add("go")
    if suffixes & {".cs", ".fs", ".csproj", ".sln", ".fsproj"} or bool(
        {"global.json", "Directory.Build.props"} & names
    ):
        languages.add("dotnet")
    if suffixes & {".java", ".kt", ".kts", ".scala", ".groovy"} or bool(
        {"pom.xml", "build.gradle", "build.gradle.kts"} & names
    ):
        languages.add("jvm")
    if suffixes & {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp"} or bool(
        {"CMakeLists.txt", "CMakePresets.json", "meson.build", "Makefile"} & names
    ):
        languages.add("cpp")
    if ".rb" in suffixes or bool({"Gemfile", "Rakefile", ".rspec"} & names):
        languages.add("ruby")
    if ".php" in suffixes or bool({"composer.json", "phpunit.xml", "phpunit.xml.dist"} & names):
        languages.add("php")
    if ".swift" in suffixes or "Package.swift" in names:
        languages.add("swift")
    if ".dart" in suffixes or "pubspec.yaml" in names:
        languages.add("dart")
    return tuple(sorted(languages))


def _frameworks(files: tuple[Path, ...]) -> tuple[str, ...]:
    names = {path.name for path in files}
    suffixes = {path.suffix.casefold() for path in files}
    frameworks: set[str] = set()
    if {"pytest.ini", "pyproject.toml", "conftest.py", "setup.cfg"} & names:
        frameworks.add("pytest")
    elif ".py" in suffixes:
        frameworks.add("unittest")
    if "Cargo.toml" in names:
        frameworks.add("cargo")
    if "nextest.toml" in names:
        frameworks.add("nextest")
    if "package.json" in names:
        frameworks.add("node")
    if any(name.startswith("vitest.config.") for name in names):
        frameworks.add("vitest")
    if any(name.startswith("jest.config.") for name in names):
        frameworks.add("jest")
    if {"go.mod", "go.work"} & names or any(name.endswith("_test.go") for name in names):
        frameworks.add("go-test")
    if "pom.xml" in names:
        frameworks.add("junit-maven")
    if "build.gradle" in names or "build.gradle.kts" in names:
        frameworks.add("junit-gradle")
    if {"CMakeLists.txt", "CMakePresets.json"} & names:
        frameworks.add("ctest")
    if suffixes & {".csproj", ".sln", ".fsproj"} or {"global.json", "Directory.Build.props"} & names:
        frameworks.add("xunit")
    if {"Gemfile", ".rspec"} & names or any(name.endswith("_spec.rb") for name in names):
        frameworks.add("rspec")
    if {"composer.json", "phpunit.xml", "phpunit.xml.dist"} & names or any(name.endswith("Test.php") for name in names):
        frameworks.add("phpunit")
    if "Package.swift" in names:
        frameworks.add("xctest")
    if "pubspec.yaml" in names:
        frameworks.add("dart-test")
    return tuple(sorted(frameworks))


_MANIFEST_NAMES = frozenset(
    {
        "pyproject.toml",
        "setup.py",
        "setup.cfg",
        "pytest.ini",
        "package.json",
        "tsconfig.json",
        "Cargo.toml",
        "go.mod",
        "go.work",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "CMakeLists.txt",
        "CMakePresets.json",
        "meson.build",
        "Gemfile",
        "composer.json",
        "phpunit.xml",
        "phpunit.xml.dist",
        "Package.swift",
        "pubspec.yaml",
        "global.json",
    }
)
_LOCKFILE_NAMES = frozenset(
    {
        "Cargo.lock",
        "poetry.lock",
        "uv.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "bun.lockb",
        "go.sum",
        "Gemfile.lock",
        "composer.lock",
        "Package.resolved",
        "pubspec.lock",
        "packages.lock.json",
        "gradle.lockfile",
    }
)
_FFI_SOURCE_MARKERS = (
    "#[pyfunction]",
    "#[pymodule]",
    "#[no_mangle]",
    'extern "C"',
    'import "C"',
    "#[napi]",
    "JNIEXPORT",
    "[DllImport",
    "ctypes.CDLL",
)


def _is_test_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/")
    name = Path(norm).name
    parts = set(Path(norm).parts)
    if parts & {"tests", "test", "__tests__", "spec", "Tests"}:
        return True
    if name.startswith("test_") and name.endswith(".py"):
        return True
    return name.endswith(
        (
            "_test.py",
            "_test.go",
            "_test.rs",
            "_test.dart",
            "_spec.rb",
            "Test.java",
            "Tests.java",
            "Test.kt",
            "Tests.cs",
            "Test.cs",
            "Test.php",
            "Tests.swift",
            ".test.ts",
            ".test.tsx",
            ".test.js",
            ".spec.ts",
            ".spec.js",
        )
    )


def _source_ffi_boundaries(root: Path, relative: tuple[str, ...]) -> tuple[str, ...]:
    detected: list[str] = []
    for rel in relative:
        if rel.endswith((".so", ".dll", ".dylib", ".pyd")):
            detected.append(rel)
            continue
        if not rel.endswith((".rs", ".c", ".h", ".go", ".py", ".cs", ".ts", ".js", ".cpp")):
            continue
        candidate = root / rel
        try:
            if candidate.stat().st_size > 256 * 1024:
                continue
            snippet = candidate.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if any(marker in snippet for marker in _FFI_SOURCE_MARKERS):
            detected.append(rel)
    return tuple(detected)


def inspect_project(root: Path, *, project_id: str | None = None) -> ProjectProfile:
    """Inspect metadata only; test/build commands are intentionally not run."""

    resolved = root.expanduser().resolve()
    if not resolved.is_dir():
        raise ValueError("project root must be an existing directory")
    files = tuple(_iter_files(resolved))
    relative = tuple(_safe_relative(path, resolved) for path in files)
    manifests = tuple(
        path
        for path in relative
        if Path(path).name in _MANIFEST_NAMES or path.lower().endswith((".csproj", ".sln", ".fsproj"))
    )
    test_roots = tuple(path for path in relative if _is_test_path(path))
    build_roots = tuple(
        path
        for path in relative
        if Path(path).name
        in {
            "Cargo.toml",
            "CMakeLists.txt",
            "pyproject.toml",
            "pom.xml",
            "build.gradle",
            "build.gradle.kts",
            "go.mod",
            "Package.swift",
        }
        or path.lower().endswith((".csproj", ".sln"))
    )
    lockfiles = tuple(path for path in relative if Path(path).name in _LOCKFILE_NAMES)
    ci_files = tuple(path for path in relative if path.startswith(".github/workflows/"))
    generated = tuple(
        path for path in relative if any(part in {"generated", "gen", "dist", "build"} for part in Path(path).parts)
    )
    ffi = _source_ffi_boundaries(resolved, relative)
    revision, dirty = _source_revision(resolved, files)
    stable_id = project_id or f"project-{canonical_hash({'root_path': str(resolved)})[:16]}"
    return ProjectProfile(
        project_id=stable_id,
        root_path=str(resolved),
        languages=_languages(files),
        frameworks=_frameworks(files),
        manifests=manifests,
        test_roots=test_roots,
        build_roots=build_roots,
        generated_sources=generated,
        lockfiles=lockfiles,
        ci_files=ci_files,
        ffi_boundaries=ffi,
        dirty_workspace=dirty,
        dynamic_dependencies=not bool(lockfiles),
        source_revision=revision,
        discovery_status="PASSIVE_COMPLETE" if revision != UNKNOWN else "PASSIVE_INCOMPLETE",
    )


__all__ = ["inspect_project", "workspace_change_paths"]
