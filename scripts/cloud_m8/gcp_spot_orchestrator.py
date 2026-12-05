#!/usr/bin/env python3
"""GCP Spot & On-Demand VM Orchestrator for AEGIS Research & Cloud Verification.

Provisions ephemeral research/verification VMs across Day-1 and quota-scaled profiles
(`c3-standard-22-lssd`, `n2-standard-8`, `e2-standard-2/4`, `t2a-standard-16`) with:
  --no-address (0 public IPs; outbound via Cloud NAT `aegis-nat-gw`, inbound via IAP)
  --boot-disk-type=pd-balanced (preserves regional SSD_TOTAL_GB quota)
  --provisioning-model=SPOT --instance-termination-action=DELETE (or STANDARD)
  --labels=owner=aegis,task=verification,phase=m8,tier=spot

Packages the full repository (preserving `.git` and `desktop/`), uploads to unique
run-scoped GCS paths (`gs://{bucket}/runs/{prefix}/repo.tar.gz`), injects
`startup_compute.sh` without mutating tracked files, monitors sentinels, extracts
receipts, and guarantees immediate VM teardown.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, cast

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.cloud_m8.provenance import (  # noqa: E402
    DEFAULT_ARTIFACT_REGISTRY,
    DEFAULT_PROJECT,
    DEFAULT_RESEARCH_BUCKET,
    DEFAULT_ZONE,
    LABEL_ATTRIBUTION,
    get_git_head_sha,
    resolve_cli_executable,
    run_cli_cmd,
    sha256_file,
)

STARTUP_SCRIPT = Path(__file__).resolve().parent / "startup_compute.sh"
DEFAULT_BUCKET = DEFAULT_RESEARCH_BUCKET
SPOT_MINIMAL_SCOPES = (
    "https://www.googleapis.com/auth/devstorage.read_write,"
    "https://www.googleapis.com/auth/compute,"
    "https://www.googleapis.com/auth/logging.write"
)

_PROJECT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,62}$")
_ZONE_RE = re.compile(r"^[a-z0-9-]{2,63}$")
_TIER_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$")
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_VM_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
_MACHINE_TYPE_RE = re.compile(r"^[a-z0-9-]{1,63}$")
_HEAD_SHA_RE = re.compile(r"^([0-9a-fA-F]{7,40}|HEAD|UNKNOWN_HEAD)$")
_REGISTRY_RE = re.compile(r"^[A-Za-z0-9._/-]{1,256}$")
_GOLDEN_IMAGE_RE = re.compile(r"^[A-Za-z0-9._/-]{1,256}(?::[A-Za-z0-9._-]{1,64}|@sha256:[0-9a-fA-F]{64})?$")
_SECRET_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,127}$")
_SERVICE_ACCOUNT_RE = re.compile(r"^[a-zA-Z0-9._-]+@[a-zA-Z0-9.-]+$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
DEFAULT_MAX_USD: Final[float] = 15.0
MAX_ALLOWED_BUDGET_CAP_USD: Final[float] = 500.0


class BudgetGuardError(RuntimeError):
    """Fail-closed error raised when estimated worst-case VM spend exceeds max_usd."""


_BLOCKED_SECRET_ENV_PREFIXES: tuple[str, ...] = (
    "LD_",
    "DYLD_",
    "PYTHON",
    "NODE_",
    "BASH_FUNC_",
    "RUSTC_",
    "CARGO_",
)
_BLOCKED_SECRET_ENV_NAMES: frozenset[str] = frozenset(
    {"PATH", "IFS", "ENV", "BASH_ENV", "SHELL", "HOME", "USER", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"}
)


def _validate_safe_field(name: str, value: object, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise ValueError(f"Invalid or unsafe SpotVMConfig field {name!r}: {value!r}")
    return value


def _validate_secret_name(name: object) -> str:
    if not isinstance(name, str) or _SECRET_NAME_RE.fullmatch(name) is None:
        raise ValueError(f"Invalid or unsafe secret name: {name!r}")
    env_var = name.upper().replace("-", "_")
    if env_var in _BLOCKED_SECRET_ENV_NAMES or any(env_var.startswith(p) for p in _BLOCKED_SECRET_ENV_PREFIXES):
        raise ValueError(f"Forbidden loader/runtime secret environment name: {name!r}")
    return name


TIER_MACHINE_MAP: dict[str, str] = {
    "h1": "e2-standard-2",
    "h2": "e2-standard-4",
    "ctrl-e2": "e2-standard-2",
    "eval-n2": "n2-standard-8",
    "bench-c3": "c3-standard-22-lssd",
    "bench-c3-8": "c3-standard-8-lssd",
    "bench-c4": "c4-standard-8",
    "bench-c4-16": "c4-standard-16",
    "c4": "c4-standard-8",
    "arm64-t2a": "t2a-standard-16",
    "arm64-c4a": "c4a-standard-8",
    "arm64-c4a-16": "c4a-standard-16",
    "c4a": "c4a-standard-8",
}

FAMILY_QUOTA_METRIC_MAP: Final[dict[str, str]] = {
    "c3": "C3_CPUS",
    "c4": "C4_CPUS",
    "c4a": "C4A_CPUS",
    "t2a": "T2A_CPUS",
    "e2": "E2_CPUS",
    "n2": "N2_CPUS",
}

# Conservative us-central1 per-vCPU hourly reference rates (On-Demand / Spot) used for
# fail-closed pre-flight worst-case budget guards (includes standard 4 GiB RAM per vCPU).
_FAMILY_PER_VCPU_HOURLY_USD: Final[dict[str, tuple[float, float]]] = {
    "e2": (0.0335, 0.0110),
    "n2": (0.0486, 0.0155),
    "c3": (0.0522, 0.0165),
    "c4": (0.0565, 0.0180),
    "c4a": (0.0445, 0.0145),
    "t2a": (0.0385, 0.0125),
}
_DISK_GB_MONTH_USD: Final[dict[str, float]] = {
    "pd-standard": 0.04,
    "pd-balanced": 0.10,
    "pd-ssd": 0.17,
    "hyperdisk-balanced": 0.08,
}
_LOCAL_SSD_375GB_HOURLY_USD: Final[float] = 0.042
_NAT_CONSERVATIVE_GB_BUFFER: Final[float] = 4.0
_NAT_USD_PER_GB: Final[float] = 0.045


def parse_machine_spec(machine_type: str) -> tuple[str, int, bool]:
    """Parse `(family, vcpus, has_local_ssd)` from a GCE machine type string."""
    lower = machine_type.strip().lower()
    parts = lower.split("-")
    family = parts[0] if parts else "e2"
    has_lssd = "lssd" in parts
    vcpus = 4
    for tok in parts[1:]:
        if tok.isdigit():
            vcpus = max(1, int(tok))
            break
    return family, vcpus, has_lssd


def estimate_worst_case_spend_usd(config: SpotVMConfig) -> dict[str, float]:
    """Compute conservative worst-case USD spend over `max_runtime_seconds` for pre-flight budget guard."""
    family, vcpus, has_lssd = parse_machine_spec(config.machine_type)
    od_rate, spot_rate = _FAMILY_PER_VCPU_HOURLY_USD.get(family, (0.065, 0.025))
    per_vcpu_hr = spot_rate if config.provisioning_model == "SPOT" else od_rate
    hours = float(config.max_runtime_seconds) / 3600.0
    compute_usd = per_vcpu_hr * vcpus * hours
    disk_gb_month = _DISK_GB_MONTH_USD.get(config.boot_disk_type.lower(), 0.17)
    disk_usd = (float(config.boot_disk_size_gb) * disk_gb_month / 730.0) * hours
    lssd_count = max(1, vcpus // 8) if has_lssd else 0
    local_ssd_usd = lssd_count * _LOCAL_SSD_375GB_HOURLY_USD * hours
    # Private Google Access routes GCS + Artifact Registry at $0/GB; without PGA include conservative NAT buffer.
    egress_buffer_usd = 0.0 if config.private_google_access else (_NAT_CONSERVATIVE_GB_BUFFER * _NAT_USD_PER_GB)
    total = compute_usd + disk_usd + local_ssd_usd + egress_buffer_usd
    return {
        "vcpus": float(vcpus),
        "hours": round(hours, 4),
        "compute_usd": round(compute_usd, 6),
        "disk_usd": round(disk_usd, 6),
        "local_ssd_usd": round(local_ssd_usd, 6),
        "egress_buffer_usd": round(egress_buffer_usd, 6),
        "total_worst_case_usd": round(total, 6),
        "max_usd": float(config.max_usd),
    }


@dataclass(frozen=True)
class SpotVMConfig:
    project_id: str = DEFAULT_PROJECT
    zone: str = DEFAULT_ZONE
    tier: str = "h2"
    gcs_bucket: str = DEFAULT_BUCKET
    run_id: str = field(default_factory=lambda: f"m8-{int(time.time())}")
    vm_name: str = ""
    machine_type: str = ""
    provisioning_model: str = "SPOT"
    no_address: bool = True
    boot_disk_type: str = "pd-balanced"
    boot_disk_size_gb: int = 100
    head_sha: str = ""
    artifact_registry: str = DEFAULT_ARTIFACT_REGISTRY
    fuzz_seconds: int = 300
    fuzz_runs: int = 0
    secret_names: tuple[str, ...] = ()
    sccache_enabled: bool = True
    max_runtime_seconds: int = 3600
    service_account: str = ""
    repo_archive_sha256: str = ""
    max_usd: float = DEFAULT_MAX_USD
    private_google_access: bool = True
    subnet: str = ""
    golden_image: str = ""

    def __post_init__(self) -> None:
        if not self.gcs_bucket:
            object.__setattr__(self, "gcs_bucket", DEFAULT_BUCKET)
        if not self.machine_type:
            resolved = TIER_MACHINE_MAP.get(self.tier.lower(), "e2-standard-4")
            object.__setattr__(self, "machine_type", resolved)
        normalized_model = self.provisioning_model.upper()
        if normalized_model not in {"SPOT", "STANDARD"}:
            raise ValueError(f"Unsupported provisioning_model: {self.provisioning_model}")
        object.__setattr__(self, "provisioning_model", normalized_model)
        if not 60 <= int(self.max_runtime_seconds) <= 14_400:
            raise ValueError("max_runtime_seconds must be between 60 and 14400")
        object.__setattr__(self, "max_runtime_seconds", int(self.max_runtime_seconds))
        if (
            type(self.max_usd) not in (int, float)
            or not math.isfinite(float(self.max_usd))
            or not (0.0 < float(self.max_usd) <= MAX_ALLOWED_BUDGET_CAP_USD)
        ):
            raise ValueError(f"max_usd must be finite within (0, {MAX_ALLOWED_BUDGET_CAP_USD}]")
        object.__setattr__(self, "max_usd", float(self.max_usd))
        _validate_safe_field("project_id", self.project_id, _PROJECT_ID_RE)
        _validate_safe_field("zone", self.zone, _ZONE_RE)
        _validate_safe_field("tier", self.tier, _TIER_RE)
        _validate_safe_field("gcs_bucket", self.gcs_bucket, _BUCKET_RE)
        _validate_safe_field("run_id", self.run_id, _RUN_ID_RE)
        if self.vm_name:
            _validate_safe_field("vm_name", self.vm_name, _VM_NAME_RE)
        _validate_safe_field("machine_type", self.machine_type, _MACHINE_TYPE_RE)
        _validate_safe_field("boot_disk_type", self.boot_disk_type, _MACHINE_TYPE_RE)
        if self.subnet:
            _validate_safe_field("subnet", self.subnet, _MACHINE_TYPE_RE)
        if self.head_sha:
            _validate_safe_field("head_sha", self.head_sha, _HEAD_SHA_RE)
        if self.artifact_registry:
            _validate_safe_field("artifact_registry", self.artifact_registry, _REGISTRY_RE)
        if self.golden_image:
            _validate_safe_field("golden_image", self.golden_image, _GOLDEN_IMAGE_RE)
        if self.service_account:
            _validate_safe_field("service_account", self.service_account, _SERVICE_ACCOUNT_RE)
        if self.repo_archive_sha256:
            _validate_safe_field("repo_archive_sha256", self.repo_archive_sha256, _SHA256_HEX_RE)
        for sec in self.secret_names:
            _validate_secret_name(sec)

    @property
    def resolved_service_account(self) -> str:
        if self.service_account:
            return self.service_account
        return f"aegis-m8-spot-runner@{self.project_id}.iam.gserviceaccount.com"

    @property
    def region(self) -> str:
        parts = self.zone.rsplit("-", 1)
        return parts[0] if len(parts) == 2 else self.zone

    @property
    def resolved_vm_name(self) -> str:
        if self.vm_name:
            return self.vm_name
        safe_tier = self.tier.lower().replace("_", "-")
        return f"aegis-spot-{safe_tier}-{self.run_id}"

    @property
    def resolved_run_prefix(self) -> str:
        if self.head_sha and self.head_sha != "UNKNOWN_HEAD":
            return f"{self.head_sha[:12]}-{self.run_id}"
        return self.run_id


class GCPSpotOrchestrator:
    """Orchestrates ephemeral Spot/On-Demand VM execution for verification and Phase 0 gates."""

    def __init__(self, root: Path = ROOT, artifacts_dir: Path | str | None = None) -> None:
        self.root = root
        self.artifacts_dir = Path(artifacts_dir) if artifacts_dir is not None else (root / "artifacts")
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)

    @property
    def _local_dir(self) -> Path:
        if self.artifacts_dir.resolve() != (self.root / "artifacts").resolve():
            return self.artifacts_dir / ".local"
        return self.root / ".local"

    def _run_cmd(
        self,
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        check: bool = True,
        capture_output: bool = True,
        timeout: int | float | None = 300,
    ) -> subprocess.CompletedProcess[str]:
        return run_cli_cmd(
            cmd,
            cwd=self.root,
            env=env,
            check=check,
            capture_output=capture_output,
            timeout=timeout,
        )

    def verify_auth(self) -> tuple[bool, str]:
        """Pre-flight Step 0 verification of gcloud credentials."""
        exe = resolve_cli_executable("gcloud")
        if shutil.which(exe) is None and shutil.which("gcloud") is None:
            return False, "gcloud CLI is not installed or not in PATH."
        try:
            res = self._run_cmd(
                ["gcloud", "auth", "list", "--format=json", "--quiet"],
                check=False,
            )
            if res.returncode != 0:
                return False, f"gcloud auth list failed: {res.stderr.strip()}"
            raw_accounts: Any = json.loads(res.stdout) if res.stdout.strip() else []
            accounts = (
                [cast(dict[str, Any], item) for item in cast(list[Any], raw_accounts) if isinstance(item, dict)]
                if isinstance(raw_accounts, list)
                else []
            )
            active = [a for a in accounts if a.get("status") == "ACTIVE"]
            if not active:
                return False, "No active credentialed account found in gcloud auth list."
            return True, str(active[0].get("account", "unknown"))
        except Exception as exc:
            return False, f"Auth verification exception: {exc}"

    def check_budget_guard(self, config: SpotVMConfig) -> tuple[bool, dict[str, float], str]:
        """Hard pre-flight USD budget guard aborting when worst-case spend exceeds config.max_usd."""
        estimate = estimate_worst_case_spend_usd(config)
        worst_case = estimate["total_worst_case_usd"]
        if worst_case > config.max_usd:
            return (
                False,
                estimate,
                f"budget cap exceeded: estimated worst-case spend ${worst_case:.4f} > max_usd=${config.max_usd:.2f} "
                f"for {config.machine_type} ({config.provisioning_model}, max_runtime_sec={config.max_runtime_seconds})",
            )
        return True, estimate, f"budget_ok:${worst_case:.4f}<=${config.max_usd:.2f}"

    def check_global_quota(self, config: SpotVMConfig) -> tuple[bool, str]:
        """Fail fast when global project-wide CPUS_ALL_REGIONS quota cannot fit the VM."""
        _family, required_vcpus, _lssd = parse_machine_spec(config.machine_type)
        try:
            res = self._run_cmd(
                [
                    "gcloud",
                    "compute",
                    "project-info",
                    "describe",
                    f"--project={config.project_id}",
                    "--format=json",
                    "--quiet",
                ],
                check=False,
            )
            if res.returncode != 0:
                return False, f"global project-info quota describe failed: {res.stderr.strip()}"
            raw_obj: object = json.loads(res.stdout) if res.stdout.strip() else {}
            raw = cast(dict[str, Any], raw_obj) if isinstance(raw_obj, dict) else {}
            quotas_raw: object = raw.get("quotas", [])
            quotas = cast(list[object], quotas_raw) if isinstance(quotas_raw, list) else []
            by_metric: dict[str, tuple[float, float]] = {}
            for item_obj in quotas:
                if isinstance(item_obj, dict):
                    item = cast(dict[str, Any], item_obj)
                    by_metric[str(item.get("metric", ""))] = (
                        float(item.get("limit", 0.0)),
                        float(item.get("usage", 0.0)),
                    )
            if "CPUS_ALL_REGIONS" not in by_metric:
                return False, "CPUS_ALL_REGIONS metric missing from project-info quotas"
            limit, usage = by_metric["CPUS_ALL_REGIONS"]
            headroom = limit - usage
            if limit <= 0.0 or headroom < float(required_vcpus):
                return (
                    False,
                    f"CPUS_ALL_REGIONS insufficient for {config.machine_type} "
                    f"(required={required_vcpus}, limit={limit}, usage={usage}, headroom={headroom})",
                )
            return True, f"global_quota_ok:CPUS_ALL_REGIONS({headroom:.0f}>={required_vcpus})"
        except Exception as exc:
            return False, f"Global quota verification exception: {exc}"

    def check_regional_quota(self, config: SpotVMConfig) -> tuple[bool, str]:
        """Fail fast when regional CPUS/PREEMPTIBLE_CPUS or family quota (C3/C4/C4A/T2A/E2) blocks launch."""
        family, required_vcpus, _lssd = parse_machine_spec(config.machine_type)
        family_metric = FAMILY_QUOTA_METRIC_MAP.get(family)
        try:
            res = self._run_cmd(
                [
                    "gcloud",
                    "compute",
                    "regions",
                    "describe",
                    config.region,
                    f"--project={config.project_id}",
                    "--format=json",
                    "--quiet",
                ],
                check=False,
            )
            if res.returncode != 0:
                return False, f"regional quota describe failed for {config.region}: {res.stderr.strip()}"
            raw_obj: object = json.loads(res.stdout) if res.stdout.strip() else {}
            raw = cast(dict[str, Any], raw_obj) if isinstance(raw_obj, dict) else {}
            quotas_raw: object = raw.get("quotas", [])
            quotas = cast(list[object], quotas_raw) if isinstance(quotas_raw, list) else []
            by_metric: dict[str, tuple[float, float]] = {}
            for item_obj in quotas:
                if isinstance(item_obj, dict):
                    item = cast(dict[str, Any], item_obj)
                    by_metric[str(item.get("metric", ""))] = (
                        float(item.get("limit", 0.0)),
                        float(item.get("usage", 0.0)),
                    )
            if config.provisioning_model == "SPOT":
                limit, usage = by_metric.get("PREEMPTIBLE_CPUS", (0.0, 0.0))
                if limit <= 0.0 or (limit - usage) < float(required_vcpus):
                    return (
                        False,
                        f"PREEMPTIBLE_CPUS exhausted in {config.region} for {config.machine_type} "
                        f"(required={required_vcpus}, limit={limit}, usage={usage}); "
                        "request a Spot quota increase or authorize --provisioning-model STANDARD with hard TTL",
                    )
            else:
                limit, usage = by_metric.get("CPUS", (0.0, 0.0))
                if limit <= 0.0 or (limit - usage) < float(required_vcpus):
                    return (
                        False,
                        f"CPUS exhausted in {config.region} for {config.machine_type} "
                        f"(required={required_vcpus}, limit={limit}, usage={usage})",
                    )

            if family_metric is not None and family_metric in by_metric:
                fam_limit, fam_usage = by_metric[family_metric]
                if fam_limit <= 0.0 or (fam_limit - fam_usage) < float(required_vcpus):
                    return (
                        False,
                        f"{family_metric} exhausted in {config.region} for {config.machine_type} "
                        f"(required={required_vcpus}, limit={fam_limit}, usage={fam_usage})",
                    )
            return True, f"quota_ok:{config.region}:{config.provisioning_model}:{family_metric or family}"
        except Exception as exc:
            return False, f"Quota verification exception: {exc}"

    def check_all_quotas(self, config: SpotVMConfig) -> tuple[bool, str]:
        """Verify both global CPUS_ALL_REGIONS and regional + family CPU quotas before launch."""
        glob_ok, glob_detail = self.check_global_quota(config)
        if not glob_ok:
            return False, glob_detail
        reg_ok, reg_detail = self.check_regional_quota(config)
        if not reg_ok:
            return False, reg_detail
        return True, f"{glob_detail};{reg_detail}"

    @staticmethod
    def repo_gcs_uri(config: SpotVMConfig) -> str:
        return f"gs://{config.gcs_bucket}/runs/{config.resolved_run_prefix}/repo.tar.gz"

    @staticmethod
    def sentinel_gcs_uri(config: SpotVMConfig) -> str:
        return f"gs://{config.gcs_bucket}/runs/{config.resolved_run_prefix}/DONE-{config.resolved_vm_name}"

    @staticmethod
    def failure_gcs_uri(config: SpotVMConfig) -> str:
        return f"gs://{config.gcs_bucket}/runs/{config.resolved_run_prefix}/FAILURE-{config.resolved_vm_name}"

    @staticmethod
    def failure_log_gcs_uri(config: SpotVMConfig) -> str:
        return (
            f"gs://{config.gcs_bucket}/runs/{config.resolved_run_prefix}/startup-failure-{config.resolved_vm_name}.log"
        )

    @staticmethod
    def evidence_gcs_uri(config: SpotVMConfig) -> str:
        return f"gs://{config.gcs_bucket}/runs/{config.resolved_run_prefix}/evidence-{config.resolved_vm_name}.tar.gz"

    def package_repository(self, output_tar: Path) -> Path:
        """Package repository sources while strictly excluding secrets, private agent state, and build caches."""
        output_tar.parent.mkdir(parents=True, exist_ok=True)
        exclude_top_dirs = {
            ".venv",
            "venv",
            "target",
            "__pycache__",
            ".pytest_cache",
            ".agents",
            ".aegis",
            ".codex",
            ".cursor",
            ".cursorrules",
            ".serena",
            ".sixth",
            ".claude",
            ".gemini",
            "graphify-out",
            "node_modules",
            ".local",
            "dist",
            ".wheel-smoke",
        }
        exclude_any_parts = {
            ".venv",
            "venv",
            "target",
            "__pycache__",
            ".pytest_cache",
            ".mypy_cache",
            ".ruff_cache",
            "node_modules",
            ".agents",
            ".aegis",
            ".codex",
            ".cursor",
            ".cursorrules",
            ".serena",
            ".sixth",
            ".claude",
            ".gemini",
            "graphify-out",
            ".local",
            ".wheel-smoke",
        }
        exclude_artifact_subdirs = {"suites", "suite-status", "evidence", "private"}
        allowed_env_templates = {".env.example", ".env.template", ".env.sample"}
        excluded_git_children = {
            "config",
            "credentials",
            "hooks",
            "logs",
            "worktrees",
            "modules",
            "fetch_head",
            "commit_editmsg",
            "info",
        }
        excluded_secret_filenames = {
            "id_rsa",
            "id_ed25519",
            "id_ecdsa",
            "id_dsa",
            ".netrc",
            ".npmrc",
            ".pypirc",
            "credentials.json",
            "application_default_credentials.json",
            ".htpasswd",
        }
        excluded_secret_suffixes = (
            ".pem",
            ".key",
            ".p12",
            ".pfx",
            ".jks",
            ".kdbx",
            ".ppk",
            ".sqlite",
            ".sqlite3",
            ".db",
            ".db-wal",
            ".db-shm",
            ".wal",
            ".shm",
        )

        def _is_excluded_env_name(name_lower: str) -> bool:
            if name_lower in allowed_env_templates:
                return False
            return name_lower == ".env" or name_lower.startswith(".env.")

        def _filter(tarinfo: tarfile.TarInfo) -> tarfile.TarInfo | None:
            if tarinfo.issym() or tarinfo.islnk():
                return None
            parts = Path(tarinfo.name).parts
            lower_parts: list[str] = [part.casefold() for part in parts]
            if not lower_parts:
                return None
            for part in lower_parts:
                if part in exclude_any_parts or _is_excluded_env_name(part):
                    return None
            if lower_parts[0] == ".git" and len(lower_parts) >= 2 and lower_parts[1] in excluded_git_children:
                return None
            leaf = lower_parts[-1]
            if leaf in excluded_secret_filenames or leaf.endswith(excluded_secret_suffixes):
                return None
            if len(lower_parts) >= 2 and lower_parts[0] == "artifacts" and lower_parts[1] in exclude_artifact_subdirs:
                return None
            if (
                (leaf.endswith(".pyc") or leaf.endswith(".lock"))
                and "uv.lock" not in tarinfo.name
                and "Cargo.lock" not in tarinfo.name
            ):
                return None
            return tarinfo

        with tarfile.open(output_tar, "w:gz") as tar:
            for item in sorted(self.root.iterdir(), key=lambda p: p.name):
                lower_name = item.name.casefold()
                if lower_name in exclude_top_dirs or _is_excluded_env_name(lower_name):
                    continue
                if item.is_symlink():
                    continue
                tar.add(item, arcname=item.name, filter=_filter)
        return output_tar

    def upload_archive(
        self,
        archive_path: Path,
        bucket: str,
        dry_run: bool = False,
        *,
        run_prefix: str = "",
        config: SpotVMConfig | None = None,
    ) -> str:
        """Upload repository archive to a unique run-scoped GCS URI."""
        if config is not None:
            destination = self.repo_gcs_uri(config)
        elif run_prefix:
            clean_prefix = run_prefix.strip("/")
            destination = f"gs://{bucket}/runs/{clean_prefix}/repo.tar.gz"
        else:
            fallback_id = archive_path.stem.replace("repo-", "") or f"run-{int(time.time())}"
            destination = f"gs://{bucket}/runs/{fallback_id}/repo.tar.gz"
        if dry_run:
            print(f"[DRY-RUN] Would upload {archive_path} to {destination}")
            return destination
        self._run_cmd(["gcloud", "storage", "cp", str(archive_path), destination, "--quiet"])
        return destination

    def build_create_command(
        self,
        config: SpotVMConfig,
        startup_script_path: Path,
        *,
        repo_archive_sha256: str = "",
    ) -> list[str]:
        """Build strict gcloud compute instances create arguments (no-address + IAP + NAT + minimal IAM)."""
        _validate_safe_field("project_id", config.project_id, _PROJECT_ID_RE)
        _validate_safe_field("zone", config.zone, _ZONE_RE)
        _validate_safe_field("tier", config.tier, _TIER_RE)
        _validate_safe_field("gcs_bucket", config.gcs_bucket, _BUCKET_RE)
        _validate_safe_field("run_id", config.run_id, _RUN_ID_RE)
        _validate_safe_field("machine_type", config.machine_type, _MACHINE_TYPE_RE)
        _validate_safe_field("boot_disk_type", config.boot_disk_type, _MACHINE_TYPE_RE)
        head_sha = config.head_sha or get_git_head_sha(self.root)
        _validate_safe_field("head_sha", head_sha, _HEAD_SHA_RE)
        if config.artifact_registry:
            _validate_safe_field("artifact_registry", config.artifact_registry, _REGISTRY_RE)
        for sec in config.secret_names:
            _validate_secret_name(sec)
        effective_repo_sha = repo_archive_sha256 or config.repo_archive_sha256
        if effective_repo_sha:
            _validate_safe_field("repo_archive_sha256", effective_repo_sha, _SHA256_HEX_RE)
        service_account = _validate_safe_field("service_account", config.resolved_service_account, _SERVICE_ACCOUNT_RE)

        metadata = [
            f"gcs_bucket={config.gcs_bucket}",
            f"gcs_run_prefix=runs/{config.resolved_run_prefix}",
            f"tier={config.tier}",
            f"run_id={config.run_id}",
            f"head_sha={head_sha}",
            "task=verification",
            f"artifact_registry={config.artifact_registry}",
            f"fuzz_max_total_time={max(1, int(config.fuzz_seconds))}",
            f"fuzz_runs={max(0, int(config.fuzz_runs))}",
            f"max_runtime_sec={int(config.max_runtime_seconds)}",
            f"private_google_access={'true' if config.private_google_access else 'false'}",
            f"max_usd={config.max_usd:.2f}",
        ]
        if config.golden_image:
            metadata.append(f"golden_image={config.golden_image}")
        if effective_repo_sha:
            metadata.append(f"repo_archive_sha256={effective_repo_sha}")
        if config.sccache_enabled and config.gcs_bucket:
            metadata.append(f"sccache_prefix=gs://{config.gcs_bucket}/sccache")
        if config.secret_names:
            # Secret NAMES only (colon-separated to avoid Windows cmd.exe '|' pipe metacharacter).
            metadata.append(f"secret_names={':'.join(config.secret_names)}")

        cmd = [
            "gcloud",
            "compute",
            "instances",
            "create",
            config.resolved_vm_name,
            f"--project={config.project_id}",
            f"--zone={config.zone}",
            f"--machine-type={config.machine_type}",
            f"--provisioning-model={config.provisioning_model}",
        ]
        if config.provisioning_model == "SPOT":
            cmd.append("--instance-termination-action=DELETE")
        if config.no_address:
            cmd.append("--no-address")
        if config.subnet:
            cmd.append(f"--subnet={config.subnet}")
        cmd.extend(
            [
                f"--labels={LABEL_ATTRIBUTION}",
                f"--metadata={','.join(metadata)}",
                f"--metadata-from-file=startup-script={startup_script_path}",
                f"--service-account={service_account}",
                f"--scopes={SPOT_MINIMAL_SCOPES}",
                "--image-family=debian-12",
                "--image-project=debian-cloud",
                f"--boot-disk-size={config.boot_disk_size_gb}GB",
                f"--boot-disk-type={config.boot_disk_type}",
                "--quiet",
            ]
        )
        return cmd

    @staticmethod
    def iap_ssh_command(config: SpotVMConfig, remote_cmd: str = "") -> list[str]:
        """Build an IAP-tunneled SSH command for `--no-address` private VMs."""
        cmd = [
            "gcloud",
            "compute",
            "ssh",
            config.resolved_vm_name,
            f"--project={config.project_id}",
            f"--zone={config.zone}",
            "--tunnel-through-iap",
        ]
        if remote_cmd:
            cmd.extend(["--command", remote_cmd])
        return cmd

    def _stage_lf_startup_script(self, config: SpotVMConfig, startup_script_path: Path) -> Path:
        """Return an LF-normalized startup script path without ever mutating tracked sources."""
        if not startup_script_path.is_file():
            return startup_script_path
        script_bytes = startup_script_path.read_bytes()
        if b"\r\n" not in script_bytes:
            return startup_script_path
        staged_dir = self._local_dir / "tmp"
        staged_dir.mkdir(parents=True, exist_ok=True)
        staged_path = staged_dir / f"startup-{config.resolved_vm_name}.sh"
        staged_path.write_bytes(script_bytes.replace(b"\r\n", b"\n"))
        return staged_path

    def provision_spot_vm(
        self,
        config: SpotVMConfig,
        startup_script_path: Path,
        dry_run: bool = False,
        *,
        repo_archive_sha256: str = "",
    ) -> dict[str, Any]:
        """Provision VM without modifying tracked startup_compute.sh on disk."""
        effective_script = (
            startup_script_path if dry_run else self._stage_lf_startup_script(config, startup_script_path)
        )
        cmd = self.build_create_command(config, effective_script, repo_archive_sha256=repo_archive_sha256)
        if dry_run:
            print(f"[DRY-RUN] Proposing VM creation command:\n  {' '.join(cmd)}")
            return {
                "status": "DRY_RUN_PROPOSED",
                "vm_name": config.resolved_vm_name,
                "command": cmd,
                "tier": config.tier,
                "machine_type": config.machine_type,
                "no_address": config.no_address,
                "repo_gcs_uri": self.repo_gcs_uri(config),
            }

        print(f"[+] Provisioning VM: {config.resolved_vm_name} ({config.machine_type}, {config.provisioning_model})...")
        proc = self._run_cmd(cmd, check=True)
        return {
            "status": "PROVISIONED",
            "vm_name": config.resolved_vm_name,
            "stdout": proc.stdout,
            "created_at_utc": datetime.now(UTC).isoformat(),
            "repo_gcs_uri": self.repo_gcs_uri(config),
        }

    def monitor_execution(
        self,
        config: SpotVMConfig,
        timeout_seconds: int = 2700,
        poll_interval: int = 30,
        dry_run: bool = False,
        *,
        wait_fn: Callable[[float], None] | None = None,
    ) -> bool:
        """Monitor unique GCS completion or failure sentinel for the VM run."""
        sentinel_uri = self.sentinel_gcs_uri(config)
        failure_uri = self.failure_gcs_uri(config)
        if dry_run:
            print(f"[DRY-RUN] Simulating monitoring for {config.resolved_vm_name} (sentinel {sentinel_uri})")
            return True

        if not config.gcs_bucket:
            print("[!] No GCS bucket provided. Relying on serial port output or timeout.")
            return True

        sleeper = wait_fn or time.sleep
        start_time = time.monotonic()
        print(f"[+] Waiting for remote run to complete (sentinel: {sentinel_uri})...")
        while (time.monotonic() - start_time) < timeout_seconds:
            res_fail = self._run_cmd(["gcloud", "storage", "ls", failure_uri, "--quiet"], check=False)
            if res_fail.returncode == 0:
                print(f"[-] Failure sentinel detected at {failure_uri}! Downloading diagnostics...")
                log_uri = self.failure_log_gcs_uri(config)
                log_dest = self.artifacts_dir / f"startup-failure-{config.resolved_vm_name}.log"
                self._run_cmd(["gcloud", "storage", "cp", log_uri, str(log_dest), "--quiet"], check=False)
                if log_dest.is_file():
                    print(f"[-] Downloaded failure log to {log_dest}")
                return False

            res_done = self._run_cmd(["gcloud", "storage", "ls", sentinel_uri, "--quiet"], check=False)
            if res_done.returncode == 0:
                print("[+] Completion sentinel detected!")
                return True
            sleeper(poll_interval)

        print(f"[-] Timeout reached ({timeout_seconds}s) waiting for {sentinel_uri}")
        return False

    def retrieve_evidence(
        self,
        config: SpotVMConfig,
        output_dir: Path,
        dry_run: bool = False,
    ) -> list[Path]:
        """Download run-scoped evidence archive from GCS and unpack JSON receipts safely."""
        output_dir.mkdir(parents=True, exist_ok=True)
        retrieved: list[Path] = []
        if dry_run or not config.gcs_bucket:
            if dry_run:
                print(f"[DRY-RUN] Simulating retrieval of receipts into {output_dir}")
            return retrieved

        evidence_uri = self.evidence_gcs_uri(config)
        dest_archive = output_dir / f"evidence-{config.resolved_vm_name}.tar.gz"
        res = self._run_cmd(["gcloud", "storage", "cp", evidence_uri, str(dest_archive), "--quiet"], check=False)
        if res.returncode == 0 and dest_archive.is_file():
            with tarfile.open(dest_archive, "r:gz") as tar:
                tar.extractall(output_dir, filter="data")
                for name in tar.getnames():
                    extracted_path = output_dir / name
                    if extracted_path.is_file() and name.endswith(".json"):
                        retrieved.append(extracted_path)
            print(f"[+] Extracted {len(retrieved)} receipts from remote VM.")
        return retrieved

    def teardown_vm(self, config: SpotVMConfig, dry_run: bool = False) -> None:
        """Delete VM immediately to prevent idle spend."""
        cmd = [
            "gcloud",
            "compute",
            "instances",
            "delete",
            config.resolved_vm_name,
            f"--project={config.project_id}",
            f"--zone={config.zone}",
            "--quiet",
        ]
        if dry_run:
            print(f"[DRY-RUN] Proposing teardown command:\n  {' '.join(cmd)}")
            return
        print(f"[+] Tearing down VM {config.resolved_vm_name}...")
        self._run_cmd(cmd, check=False)

    def execute_stage(
        self,
        config: SpotVMConfig,
        *,
        dry_run: bool = False,
        timeout: int = 2700,
    ) -> dict[str, Any]:
        """Execute an end-to-end ephemeral VM verification/benchmark stage."""
        print(f"=== Starting Cloud VM Stage (Tier: {config.tier}, Machine: {config.machine_type}) ===")
        budget_ok, budget_estimate, budget_detail = self.check_budget_guard(config)
        if not budget_ok:
            raise BudgetGuardError(f"GCP pre-flight budget guard blocked launch: {budget_detail}")

        ok, auth_detail = self.verify_auth()
        if not ok and not dry_run:
            raise RuntimeError(f"GCP Authentication check failed: {auth_detail}")
        if not dry_run:
            quota_ok, quota_detail = self.check_all_quotas(config)
            if not quota_ok:
                raise RuntimeError(f"GCP quota guard blocked launch: {quota_detail}")

        archive_path = self._local_dir / f"repo-{config.run_id}.tar.gz"
        archive_sha256 = config.repo_archive_sha256
        if not dry_run:
            archive_path.parent.mkdir(parents=True, exist_ok=True)
            print(f"[+] Packaging repository to {archive_path}...")
            self.package_repository(archive_path)
            archive_sha256 = sha256_file(archive_path)
            if config.gcs_bucket:
                self.upload_archive(archive_path, config.gcs_bucket, dry_run=False, config=config)

        try:
            prov = self.provision_spot_vm(
                config,
                STARTUP_SCRIPT,
                dry_run=dry_run,
                repo_archive_sha256=archive_sha256,
            )
            if not dry_run:
                completed = self.monitor_execution(config, timeout_seconds=timeout)
                receipts = self.retrieve_evidence(config, self.artifacts_dir)
            else:
                completed = True
                receipts = []
            return {
                "tier": config.tier,
                "machine_type": config.machine_type,
                "provisioning_model": config.provisioning_model,
                "no_address": config.no_address,
                "private_google_access": config.private_google_access,
                "max_runtime_seconds": config.max_runtime_seconds,
                "budget_estimate_usd": budget_estimate,
                "status": "COMPLETED" if completed else "FAILED",
                "vm_name": config.resolved_vm_name,
                "repo_gcs_uri": self.repo_gcs_uri(config),
                "provisioning": prov,
                "receipts_count": len(receipts),
            }
        finally:
            if not dry_run:
                self.teardown_vm(config, dry_run=False)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", default=os.environ.get("CLOUDSDK_CORE_PROJECT", DEFAULT_PROJECT))
    parser.add_argument("--zone", default=DEFAULT_ZONE)
    parser.add_argument(
        "--tier",
        choices=sorted(TIER_MACHINE_MAP),
        default="h2",
    )
    parser.add_argument("--machine-type", default="", help="Explicit GCE machine type override")
    parser.add_argument("--provisioning-model", choices=["SPOT", "STANDARD"], default="SPOT")
    parser.add_argument("--allow-external-ip", action="store_true", help="Disable --no-address default")
    parser.add_argument(
        "--no-private-google-access",
        action="store_true",
        help="Disable Private Google Access assumption (adds conservative Cloud NAT egress buffer to budget guard)",
    )
    parser.add_argument("--subnet", default="", help="Optional VPC subnet name (with Private Google Access enabled)")
    parser.add_argument("--golden-image", default="", help="Pre-baked Artifact Registry golden container image URI")
    parser.add_argument("--max-usd", type=float, default=DEFAULT_MAX_USD, help="Hard USD pre-flight budget guard cap")
    parser.add_argument("--boot-disk-type", default="pd-balanced")
    parser.add_argument("--boot-disk-size-gb", type=int, default=100)
    parser.add_argument("--fuzz-seconds", type=int, default=300)
    parser.add_argument("--fuzz-runs", type=int, default=0)
    parser.add_argument("--secret-name", action="append", default=[], help="GCP Secret Manager secret name to inject")
    parser.add_argument("--bucket", default=os.environ.get("AEGIS_M8_GCS_BUCKET", DEFAULT_BUCKET))
    parser.add_argument("--dry-run", action="store_true", help="Validate parameters and simulate execution")
    parser.add_argument("--teardown-only", action="store_true", help="Teardown an existing instance by name")
    parser.add_argument("--vm-name", default="")
    parser.add_argument("--timeout", type=int, default=2700)
    parser.add_argument("--max-runtime-seconds", type=int, default=3600)
    parser.add_argument("--artifacts-dir", default=None, help="Directory to store verification receipts")
    args = parser.parse_args()

    config = SpotVMConfig(
        project_id=args.project,
        zone=args.zone,
        tier=args.tier,
        gcs_bucket=args.bucket,
        vm_name=args.vm_name,
        machine_type=args.machine_type,
        provisioning_model=args.provisioning_model,
        no_address=not args.allow_external_ip,
        boot_disk_type=args.boot_disk_type,
        boot_disk_size_gb=args.boot_disk_size_gb,
        fuzz_seconds=args.fuzz_seconds,
        fuzz_runs=args.fuzz_runs,
        secret_names=tuple(args.secret_name),
        max_runtime_seconds=args.max_runtime_seconds,
        max_usd=args.max_usd,
        private_google_access=not args.no_private_google_access,
        subnet=args.subnet,
        golden_image=args.golden_image,
    )
    orch = GCPSpotOrchestrator(artifacts_dir=args.artifacts_dir)

    if args.teardown_only:
        orch.teardown_vm(config, dry_run=args.dry_run)
        return 0

    result = orch.execute_stage(config, dry_run=args.dry_run, timeout=args.timeout)
    print(json.dumps(result, indent=2))
    return 0 if result.get("status") in {"COMPLETED", "DRY_RUN_PROPOSED"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
