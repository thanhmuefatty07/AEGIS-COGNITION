"""Fail-closed anti-leak gate for tracked files and GitHub Actions artifacts."""

from __future__ import annotations

import fnmatch
import posixpath
import re
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MAX_TEXT_BYTES = 2 * 1024 * 1024
_ARCHIVE_SUFFIX = ".local-" + "private"

LEAK_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("windows_user_path", re.compile(r"(?i)[A-Za-z]:[\\/]+Users[\\/]+[A-Za-z0-9._-]+")),
    (
        "private_archive_path",
        re.compile(
            r"(?i)(?:[A-Za-z]:[\\/]+AEGIS-COGNITION"
            + re.escape(_ARCHIVE_SUFFIX)
            + r"|"
            + re.escape(_ARCHIVE_SUFFIX)
            + r")\b"
        ),
    ),
    ("unix_user_path", re.compile(r"/(?:Users/|home/(?!runner\b))[A-Za-z0-9._-]+")),
    ("antigravity_brain_path", re.compile(r"(?i)\.gemini[\\/]+antigravity")),
    (
        "host_machine_name",
        re.compile(r"\bDESKTOP-(?!SERVICE\b)[A-Z0-9]{6,}\b|[A-Za-z0-9._-]+-MacBook-Pro\b"),
    ),
    (
        "tailscale_cgnat_ip",
        re.compile(r"\b(?!100\.64\.0\.0/10\b)100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b"),
    ),
    ("rfc1918_192_ip", re.compile(r"\b192\.168\.\d{1,3}\.\d{1,3}\b")),
)

SYNTHETIC_ALLOWLIST_PATHS: frozenset[str] = frozenset(
    {
        "tests/test_anti_leak_gate.py",
        "tests/test_browser_adapters.py",
        "tests/test_mcp_http_network_policy.py",
        "tests/test_sanitize_fuzz_logs.py",
    }
)

SYNTHETIC_EXPLICIT_MARKERS: tuple[str, ...] = (
    "192.168." + "1.55",
    "100.64." + "0.1",
    "synthetic-test-only",
)

FORBIDDEN_ARTIFACT_PREFIXES: tuple[str, ...] = (
    "artifacts/private",
    "artifacts/benchmarks",
    "artifacts/suites",
    "artifacts/evidence",
    "target/criterion",
    "fuzz/corpus",
    "fuzz/artifacts",
)

FORBIDDEN_ARTIFACT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|/)\*\.console\.log$"),
    re.compile(r"\.console\.log$"),
    re.compile(r"\.tar\.gz$"),
    re.compile(r"(?:^|/)memory-context-.*\.json$"),
    re.compile(r"(?:^|/)mmap-stream-buffer-.*\.json$"),
    re.compile(r"(?:^|/)hot-buffer-ffi-.*\.json$"),
    re.compile(r"(?:^|/)artifacts/rust-coverage\.lcov$"),
)


def _normalize_relative_path(path: str) -> str:
    return path.replace("\\", "/").removeprefix("./")


def _is_synthetic_fixture_match(relative_path: str | None, line: str) -> bool:
    if relative_path is None:
        return False
    normalized = _normalize_relative_path(relative_path)
    if normalized not in SYNTHETIC_ALLOWLIST_PATHS:
        return False
    return any(marker in line for marker in SYNTHETIC_EXPLICIT_MARKERS)


def scan_bytes(data: bytes, relative_path: str | None = None) -> list[tuple[str, int]]:
    """Return rule-name and 1-based line findings without echoing matched text."""

    if len(data) > MAX_TEXT_BYTES:
        return [("file_too_large", 0)]
    texts = [data.decode("utf-8", errors="replace")]
    if b"\x00" in data:
        texts.append(data.decode("latin-1"))
    encoding: str | None = None
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        encoding = "utf-16"
    elif b"\x00" in data:
        even_nuls = sum(byte == 0 for byte in data[::2])
        odd_nuls = sum(byte == 0 for byte in data[1::2])
        pair_count = len(data) // 2
        threshold = max(1, pair_count // 4)
        if even_nuls >= threshold and even_nuls > odd_nuls * 2:
            encoding = "utf-16-be"
        elif odd_nuls >= threshold and odd_nuls > even_nuls * 2:
            encoding = "utf-16-le"
    if encoding is not None:
        texts.append(data.decode(encoding, errors="replace"))

    findings: list[tuple[str, int]] = []
    seen: set[tuple[str, int]] = set()
    for text in texts:
        for line_number, line in enumerate(text.splitlines(), start=1):
            for rule_name, pattern in LEAK_RULES:
                finding = (rule_name, line_number)
                if finding in seen:
                    continue
                if pattern.search(line):
                    if _is_synthetic_fixture_match(relative_path, line):
                        continue
                    findings.append(finding)
                    seen.add(finding)
    return findings


def _repository_paths(root: Path, extra_args: list[str]) -> list[str]:
    result = subprocess.run(
        ["git", "ls-files", *extra_args, "-z"],
        cwd=root,
        check=True,
        capture_output=True,
    )
    return [raw for raw in result.stdout.decode("utf-8", errors="replace").split("\0") if raw]


_BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?\d*(?:\s+#.*)?$")


def _strip_yaml_inline_comment(value: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(value):
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "#" and (idx == 0 or value[idx - 1].isspace()):
            return value[:idx].rstrip()
    return value.rstrip()


def _unquote_yaml_scalar(value: str) -> str:
    stripped = _strip_yaml_inline_comment(value).strip()
    if len(stripped) >= 2 and stripped[0] == "'" and stripped[-1] == "'":
        return stripped[1:-1].replace("''", "'")
    if len(stripped) >= 2 and stripped[0] == '"' and stripped[-1] == '"':
        return stripped[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return stripped


def _extract_workflow_upload_paths(workflow_text: str) -> list[tuple[str, str]]:
    """Extract `(job_id, path_entry)` pairs for `actions/upload-artifact@*` using stdlib only."""

    results: list[tuple[str, str]] = []
    jobs_indent: int | None = None
    job_indent: int | None = None
    current_job: str | None = None
    steps_indent: int | None = None
    step_indent: int | None = None
    step_key_indent: int | None = None
    step_uses = ""
    step_paths: list[str] = []
    with_indent: int | None = None
    path_block_indent: int | None = None
    skip_block_indent: int | None = None

    def flush_step() -> None:
        nonlocal step_uses, step_paths, with_indent, path_block_indent
        if current_job is not None and step_uses.startswith("actions/upload-artifact@"):
            results.extend((current_job, entry) for entry in step_paths)
        step_uses = ""
        step_paths = []
        with_indent = None
        path_block_indent = None

    for raw_line in workflow_text.splitlines():
        if not raw_line.strip():
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped_raw = raw_line.lstrip(" ")
        if stripped_raw.startswith("#"):
            continue

        if path_block_indent is not None:
            if indent > path_block_indent:
                entry_line = _unquote_yaml_scalar(stripped_raw)
                if entry_line:
                    results_candidate = entry_line[2:].strip() if entry_line.startswith("- ") else entry_line
                    if results_candidate:
                        step_paths.append(_unquote_yaml_scalar(results_candidate))
                continue
            path_block_indent = None

        if skip_block_indent is not None:
            if indent > skip_block_indent:
                continue
            skip_block_indent = None

        content = _strip_yaml_inline_comment(stripped_raw).strip()
        if not content:
            continue

        if jobs_indent is None:
            if indent == 0 and content == "jobs:":
                jobs_indent = indent
            continue

        if indent <= jobs_indent:
            flush_step()
            jobs_indent = None
            job_indent = None
            current_job = None
            steps_indent = None
            step_indent = None
            step_key_indent = None
            if indent == 0 and content == "jobs:":
                jobs_indent = indent
            continue

        if job_indent is None:
            job_indent = indent

        if indent <= job_indent:
            flush_step()
            current_job = content[:-1].strip() if content.endswith(":") else None
            steps_indent = None
            step_indent = None
            step_key_indent = None
            continue

        if steps_indent is not None and indent <= steps_indent and not content.startswith("-"):
            flush_step()
            steps_indent = None
            step_indent = None
            step_key_indent = None

        if steps_indent is None:
            if content == "steps:":
                steps_indent = indent
            continue

        is_step_item = content == "-" or content.startswith("- ")
        if is_step_item and (step_indent is None or indent <= step_indent):
            flush_step()
            step_indent = indent
            item_rest = content[1:].lstrip(" ")
            step_key_indent = indent + (len(content) - len(item_rest))
            if not item_rest or ":" not in item_rest:
                continue
            key_raw, val_raw = item_rest.split(":", 1)
            key = key_raw.strip()
            val = val_raw.strip()
            effective_indent = step_key_indent
        else:
            if step_indent is None or indent <= step_indent:
                continue
            if with_indent is not None and indent <= with_indent:
                with_indent = None
            if ":" not in content:
                continue
            key_raw, val_raw = content.split(":", 1)
            key = key_raw.strip()
            val = val_raw.strip()
            effective_indent = indent

        if step_key_indent is not None and effective_indent == step_key_indent:
            with_indent = None
            if key == "uses":
                step_uses = _unquote_yaml_scalar(val)
            elif key == "with" and not val:
                with_indent = effective_indent
            elif _BLOCK_SCALAR_RE.match(val):
                skip_block_indent = effective_indent
        elif with_indent is not None and effective_indent > with_indent and key == "path":
            if _BLOCK_SCALAR_RE.match(val):
                path_block_indent = effective_indent
            elif val:
                unquoted = _unquote_yaml_scalar(val)
                if unquoted:
                    step_paths.append(unquoted)
        elif _BLOCK_SCALAR_RE.match(val):
            skip_block_indent = effective_indent

    flush_step()
    return results


def _is_forbidden_upload_path(raw_entry: str) -> tuple[bool, str]:
    cleaned = raw_entry.strip().replace("\\", "/")
    if not cleaned:
        return False, ""
    raw_parts = [part for part in cleaned.split("/") if part]
    if ".." in raw_parts:
        return True, cleaned
    stripped = cleaned
    while stripped.startswith("./"):
        stripped = stripped[2:]
    normalized = posixpath.normpath(stripped) if stripped else "."
    if normalized in {".", "/", "*", "**"} or normalized.startswith(("/", "../")) or normalized == "..":
        return True, normalized
    if any(
        normalized == prefix or normalized.startswith(f"{prefix}/") or prefix.startswith(f"{normalized}/")
        for prefix in FORBIDDEN_ARTIFACT_PREFIXES
    ):
        return True, normalized
    glob_base = normalized
    while glob_base.endswith(("/**", "/*")):
        glob_base = glob_base.rsplit("/", 1)[0] if "/" in glob_base else ""
    if glob_base != normalized and (
        glob_base in {"", "."}
        or any(prefix == glob_base or prefix.startswith(f"{glob_base}/") for prefix in FORBIDDEN_ARTIFACT_PREFIXES)
    ):
        return True, normalized
    if any(ch in normalized for ch in ("*", "?", "[")):
        glob_pat = normalized.replace("**", "*")
        if any(
            fnmatch.fnmatchcase(prefix, glob_pat) or fnmatch.fnmatchcase(f"{prefix}/x", glob_pat)
            for prefix in FORBIDDEN_ARTIFACT_PREFIXES
        ):
            return True, normalized
    if any(pattern.search(normalized) for pattern in FORBIDDEN_ARTIFACT_PATTERNS):
        return True, normalized
    return False, normalized


def _scan_workflow_text(rel_wf: str, text: str) -> list[tuple[str, str]]:
    violations: list[tuple[str, str]] = []
    for job_id, raw_entry in _extract_workflow_upload_paths(text):
        forbidden, label = _is_forbidden_upload_path(raw_entry)
        if forbidden:
            violations.append((f"{rel_wf}:{job_id}", f"forbidden_upload_artifact:{label}"))
    return violations


def _scan_workflow_uploads(root: Path) -> list[tuple[str, str]]:
    violations: list[tuple[str, str]] = []
    workflows_dir = root / ".github" / "workflows"
    if not workflows_dir.is_dir():
        return violations
    workflow_files = sorted(
        (*workflows_dir.glob("*.yml"), *workflows_dir.glob("*.yaml")),
        key=lambda item: item.name,
    )
    for workflow_path in workflow_files:
        rel_wf = workflow_path.relative_to(root).as_posix()
        text = workflow_path.read_text(encoding="utf-8")
        violations.extend(_scan_workflow_text(rel_wf, text))
    return violations


def _staged_paths(root: Path) -> list[str]:
    result = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"],
        cwd=root,
        check=True,
        capture_output=True,
    )
    return [raw for raw in result.stdout.decode("utf-8", errors="replace").split("\0") if raw]


def _scan_staged_blob(relative_path: str, root: Path) -> tuple[list[tuple[str, int]], bytes | None]:
    process: subprocess.Popen[bytes] | None = None
    try:
        process = subprocess.Popen(
            ["git", "show", f":{relative_path}"],
            cwd=root,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        if process.stdout is None:
            process.kill()
            process.wait()
            return [("unreadable_staged_file", 0)], None
        data = process.stdout.read(MAX_TEXT_BYTES + 1)
        if len(data) > MAX_TEXT_BYTES:
            process.stdout.close()
            if process.poll() is None:
                process.kill()
            process.wait()
            return [("file_too_large", 0)], None
        process.stdout.close()
        return_code = process.wait()
    except OSError:
        if process is not None:
            if process.stdout is not None:
                process.stdout.close()
            if process.poll() is None:
                process.kill()
            process.wait()
        return [("unreadable_staged_file", 0)], None
    if return_code != 0:
        return [("unreadable_staged_file", 0)], None
    return scan_bytes(data, relative_path=relative_path), data


def run_gate(root: Path = ROOT) -> tuple[int, list[str]]:
    """Run tracked/untracked/staged path leak and workflow upload-artifact checks."""

    repo_root = root.resolve()
    tracked = _repository_paths(repo_root, [])
    untracked = _repository_paths(repo_root, ["--others", "--exclude-standard"])
    staged = _staged_paths(repo_root)
    candidate_paths = list(dict.fromkeys([*tracked, *untracked]))

    errors: list[str] = []
    for rel_path in candidate_paths:
        path = repo_root / Path(rel_path)
        if not path.is_file():
            continue
        try:
            resolved = path.resolve(strict=True)
            resolved.relative_to(repo_root)
        except OSError, ValueError:
            errors.append(f"unresolvable_path at {rel_path}:0")
            continue
        try:
            with resolved.open("rb") as handle:
                data = handle.read(MAX_TEXT_BYTES + 1)
        except OSError:
            errors.append(f"unreadable_file at {rel_path}:0")
            continue
        for rule_name, line_number in scan_bytes(data, relative_path=rel_path):
            errors.append(f"{rule_name} at {rel_path}:{line_number}")

    for rel_path in staged:
        staged_findings, staged_bytes = _scan_staged_blob(rel_path, repo_root)
        for rule_name, line_number in staged_findings:
            errors.append(f"{rule_name} at {rel_path}:{line_number}")
        normalized_rel = rel_path.replace("\\", "/")
        if (
            staged_bytes is not None
            and normalized_rel.startswith(".github/workflows/")
            and normalized_rel.endswith((".yml", ".yaml"))
        ):
            for location, reason in _scan_workflow_text(normalized_rel, staged_bytes.decode("utf-8", errors="replace")):
                errors.append(f"{reason} at {location}")

    for location, reason in _scan_workflow_uploads(repo_root):
        errors.append(f"{reason} at {location}")

    errors = list(dict.fromkeys(errors))
    return (1 if errors else 0), errors


def main() -> int:
    code, errors = run_gate(ROOT)
    if code != 0:
        for entry in errors:
            print(f"anti-leak gate failed: {entry}")
        return 1
    print("anti-leak gate passed: 0 leaked local/LAN/Tailscale paths or forbidden workflow artifacts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
