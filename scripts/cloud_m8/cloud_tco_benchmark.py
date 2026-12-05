#!/usr/bin/env python3
"""4-Layer Cloud TCO & Unit-Economics Benchmark Harness + Report Generator.

Implements deterministic, evidence-labeled Cloud TCO analysis across 4 distinct layers:
- **Layer 1 (Compute Cost-Performance)**: GCE x86 (`e2`/`n2`/`c3`/`c4`) vs ARM64
  (`t2a`/`c4a` Google Axion) across On-Demand, Spot, 1-Year CUD, and 3-Year CUD, plus
  live/modeled Cloud Run (`512Mi..4Gi`, `1..4 vCPU`, `min-instances=0 vs 1`, CPU throttled
  vs always-allocated, concurrency `1..80`, cold-start p50/p99, and break-even QPS curve vs GCE).
  Metrics: `ops/($*s)`, `p99 @ target QPS / ($/hr)`, and minimum viable RAM tier.
- **Layer 2 (Hidden Cloud Cost Telemetry)**: Cloud NAT (`$0.045/GB`) vs Private Google
  Access (`$0/GB`), cross-zone VPC egress (`$0.01/GB`) vs single-zone placement,
  `pd-balanced`/`pd-ssd`/`hyperdisk-balanced`/Local SSD, golden image (~45s boot) vs
  15-min cold-install VM burn, and Cloud Logging/Monitoring ingestion.
- **Layer 3 (LLM / Context-Governor & Prompt-Cache Pareto Frontier)**: `$/1k agent turns`
  vs `Recall@K` / `NDCG@10`, directly integrating `core/python/aegis/cache_economics.py`
  and `aegis_cognition/verification/cost_budget.py`.
- **Layer 4 (Managed Services Comparison)**: GKE Autopilot, Cloud SQL, and Memorystore
  cost models strictly tagged `PRICE_MODELED_FROM_MEASURED_LOAD` (never falsely claimed
  `MEASURED_LIVE`).
"""

from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
import time
import urllib.request
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Literal, cast

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis_cognition.verification.cost_budget import (  # noqa: E402
    NANODOLLARS_PER_DOLLAR,
    CostBudgetController,
    CostSchedule,
    UsageTelemetry,
)
from aegis_cognition.verification.security_harness import validate_url_authority  # noqa: E402
from core.python.aegis.cache_economics import (  # noqa: E402
    CachePricing,
    CachePromptPlan,
    EconomicContextCompaction,
    estimate_cache_cost,
)

CLOUD_TCO_SCHEMA_V1: Final[str] = "aegis-cloud-tco-4layer-v1"
HOURS_PER_MONTH: Final[float] = 730.0
SECONDS_PER_HOUR: Final[float] = 3600.0
SECONDS_PER_MONTH: Final[float] = HOURS_PER_MONTH * SECONDS_PER_HOUR

EvidenceTag = Literal[
    "MEASURED_LIVE",
    "MODELED_FROM_PUBLISHED_PRICING",
    "PRICE_MODELED_FROM_MEASURED_LOAD",
]
PricingModel = Literal["on_demand", "spot", "cud_1y", "cud_3y"]
CloudRunBillingMode = Literal["cpu_throttled", "always_allocated"]

# Layer 2 canonical published GCP us-central1 unit prices (USD)
CLOUD_NAT_DATA_USD_PER_GB: Final[float] = 0.045
CLOUD_NAT_GATEWAY_USD_PER_VM_HOUR: Final[float] = 0.0014
PRIVATE_GOOGLE_ACCESS_USD_PER_GB: Final[float] = 0.0
CROSS_ZONE_VPC_EGRESS_USD_PER_GB: Final[float] = 0.01
SINGLE_ZONE_VPC_EGRESS_USD_PER_GB: Final[float] = 0.0
PD_BALANCED_USD_PER_GB_MONTH: Final[float] = 0.10
PD_SSD_USD_PER_GB_MONTH: Final[float] = 0.17
HYPERDISK_BALANCED_USD_PER_GB_MONTH: Final[float] = 0.08
LOCAL_SSD_USD_PER_GB_MONTH: Final[float] = 0.08
CLOUD_LOGGING_USD_PER_GIB: Final[float] = 0.50
CLOUD_LOGGING_FREE_GIB_MONTH: Final[float] = 50.0
CLOUD_MONITORING_USD_PER_MIB: Final[float] = 0.2580

# Cloud Run us-central1 Tier-1 published pricing (USD)
CLOUD_RUN_VCPU_SEC_REQUEST_BASED: Final[float] = 0.00002400
CLOUD_RUN_GIB_SEC_REQUEST_BASED: Final[float] = 0.00000250
CLOUD_RUN_VCPU_SEC_INSTANCE_BASED: Final[float] = 0.00001800
CLOUD_RUN_GIB_SEC_INSTANCE_BASED: Final[float] = 0.00000200
CLOUD_RUN_PER_MILLION_REQUESTS_USD: Final[float] = 0.40


# ---------------------------------------------------------------------------
# Layer 1: Compute Cost-Performance (GCE x86/ARM64 + Cloud Run + Break-Even)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class GceMachineSpec:
    """Published us-central1 compute pricing & benchmark profile for one GCE machine tier."""

    machine_type: str
    family: str
    arch: Literal["x86_64", "arm64"]
    vcpus: int
    ram_gb: float
    on_demand_usd_hr: float
    spot_usd_hr: float
    cud_1y_usd_hr: float
    cud_3y_usd_hr: float
    measured_ops_per_sec: float
    p99_ms_at_target_qps: float
    target_qps: float = 200.0
    evidence_tag: EvidenceTag = "MODELED_FROM_PUBLISHED_PRICING"

    def rate_for(self, model: PricingModel) -> float:
        return {
            "on_demand": self.on_demand_usd_hr,
            "spot": self.spot_usd_hr,
            "cud_1y": self.cud_1y_usd_hr,
            "cud_3y": self.cud_3y_usd_hr,
        }[model]


DEFAULT_GCE_CATALOG: Final[tuple[GceMachineSpec, ...]] = (
    GceMachineSpec("e2-standard-4", "e2", "x86_64", 4, 16.0, 0.1340, 0.0440, 0.0844, 0.0603, 9_500.0, 28.5),
    GceMachineSpec("n2-standard-8", "n2", "x86_64", 8, 32.0, 0.3885, 0.1240, 0.2448, 0.1748, 22_000.0, 14.2),
    GceMachineSpec("c3-standard-8", "c3", "x86_64", 8, 32.0, 0.4176, 0.1320, 0.2631, 0.1879, 29_500.0, 9.8),
    GceMachineSpec("c4-standard-8", "c4", "x86_64", 8, 32.0, 0.4520, 0.1440, 0.2848, 0.2034, 34_800.0, 8.1),
    GceMachineSpec("t2a-standard-8", "t2a", "arm64", 8, 32.0, 0.3080, 0.1000, 0.1940, 0.1386, 20_400.0, 15.6),
    GceMachineSpec("c4a-standard-8", "c4a", "arm64", 8, 32.0, 0.3560, 0.1160, 0.2243, 0.1602, 33_200.0, 8.6),
)


@dataclass(frozen=True, slots=True)
class CloudRunProfile:
    """One Cloud Run configuration across memory, vCPU, min-instances, billing, and concurrency."""

    memory_label: Literal["512Mi", "1Gi", "2Gi", "4Gi"]
    memory_gib: float
    vcpus: int
    min_instances: Literal[0, 1]
    billing_mode: CloudRunBillingMode
    concurrency: int
    avg_request_latency_ms: float = 22.0
    cold_start_p50_ms: float = 420.0
    cold_start_p99_ms: float = 1_150.0
    measured_ops_per_sec: float = 1_800.0
    p99_ms_at_target_qps: float = 34.0
    evidence_tag: EvidenceTag = "MODELED_FROM_PUBLISHED_PRICING"


DEFAULT_CLOUD_RUN_MATRIX: Final[tuple[CloudRunProfile, ...]] = (
    CloudRunProfile("512Mi", 0.5, 1, 0, "cpu_throttled", 1, 24.0, 380.0, 980.0, 650.0, 48.0),
    CloudRunProfile("512Mi", 0.5, 1, 0, "cpu_throttled", 40, 22.0, 380.0, 980.0, 1_150.0, 41.0),
    CloudRunProfile("1Gi", 1.0, 1, 0, "cpu_throttled", 80, 20.0, 410.0, 1_050.0, 1_650.0, 35.0),
    CloudRunProfile("1Gi", 1.0, 2, 1, "always_allocated", 80, 14.0, 0.0, 0.0, 3_400.0, 19.5),
    CloudRunProfile("2Gi", 2.0, 2, 0, "cpu_throttled", 40, 15.0, 460.0, 1_220.0, 3_200.0, 24.0),
    CloudRunProfile("2Gi", 2.0, 2, 1, "always_allocated", 80, 13.0, 0.0, 0.0, 3_900.0, 17.0),
    CloudRunProfile("4Gi", 4.0, 4, 0, "cpu_throttled", 80, 11.0, 540.0, 1_450.0, 6_800.0, 15.5),
    CloudRunProfile("4Gi", 4.0, 4, 1, "always_allocated", 80, 10.0, 0.0, 0.0, 7_400.0, 12.2),
)


def compute_cloud_run_hourly_usd(profile: CloudRunProfile, *, qps: float) -> float:
    """Calculate hourly Cloud Run cost (USD/hr) at steady-state `qps`."""
    if qps < 0.0 or not math.isfinite(qps):
        raise ValueError("qps must be finite and non-negative")
    req_per_hour = qps * SECONDS_PER_HOUR
    req_fee_hr = (req_per_hour / 1_000_000.0) * CLOUD_RUN_PER_MILLION_REQUESTS_USD

    # Active concurrent instance demand (Little's Law bounded by configured concurrency)
    avg_service_sec = max(0.001, profile.avg_request_latency_ms / 1000.0)
    concurrent_req = qps * avg_service_sec
    active_instances = math.ceil(concurrent_req / max(1, profile.concurrency)) if qps > 0 else 0
    running_instances = max(profile.min_instances, active_instances)

    if profile.billing_mode == "cpu_throttled":
        # Request-based billing: billed for active request handling (plus idle min_instances memory)
        billed_instance_sec_hr = active_instances * SECONDS_PER_HOUR if active_instances > 0 else 0.0
        # For low utilization, approximate active instance-seconds from request duration / concurrency
        effective_inst_sec_hr = min(
            billed_instance_sec_hr,
            max(req_per_hour * avg_service_sec / max(1, profile.concurrency), active_instances * avg_service_sec),
        )
        active_cost = effective_inst_sec_hr * (
            profile.vcpus * CLOUD_RUN_VCPU_SEC_REQUEST_BASED + profile.memory_gib * CLOUD_RUN_GIB_SEC_REQUEST_BASED
        )
        idle_min_cost = (
            profile.min_instances * SECONDS_PER_HOUR * (profile.memory_gib * CLOUD_RUN_GIB_SEC_REQUEST_BASED * 0.25)
        )
        return req_fee_hr + active_cost + idle_min_cost

    # Always-allocated (instance-based billing): billed continuously for running instances
    inst_cost_hr = (
        running_instances
        * SECONDS_PER_HOUR
        * (profile.vcpus * CLOUD_RUN_VCPU_SEC_INSTANCE_BASED + profile.memory_gib * CLOUD_RUN_GIB_SEC_INSTANCE_BASED)
    )
    return req_fee_hr + inst_cost_hr


def compute_cloud_run_vs_gce_breakeven_qps(
    cloud_run_profile: CloudRunProfile,
    gce_spec: GceMachineSpec,
    *,
    pricing_model: PricingModel = "spot",
    max_qps: float = 5_000.0,
) -> float | None:
    """Find the lowest QPS where Cloud Run hourly cost exceeds GCE hourly cost."""
    target_hr = gce_spec.rate_for(pricing_model)
    if compute_cloud_run_hourly_usd(cloud_run_profile, qps=0.0) >= target_hr:
        return 0.0
    lo, hi = 0.0, max_qps
    if compute_cloud_run_hourly_usd(cloud_run_profile, qps=hi) < target_hr:
        return None
    for _ in range(40):
        mid = 0.5 * (lo + hi)
        if compute_cloud_run_hourly_usd(cloud_run_profile, qps=mid) >= target_hr:
            hi = mid
        else:
            lo = mid
    return round(hi, 3)


def probe_live_cloud_run_latency(
    service_url: str,
    *,
    auth_token: str,
    samples: int = 10,
    timeout_seconds: float = 15.0,
) -> dict[str, object]:
    """Optional live IAM-authenticated HTTP probe measuring real cold/warm latency on Cloud Run."""
    safe_url = validate_url_authority(service_url, allowed_hosts=(), allowed_schemes=("https",), allow_loopback=False)
    latencies_ms: list[float] = []
    headers = {"Authorization": f"Bearer {auth_token}", "User-Agent": "AEGIS-Cloud-TCO-Probe/1.0"}
    for _ in range(max(1, samples)):
        req = urllib.request.Request(safe_url, headers=headers, method="GET")
        t0 = time.perf_counter()
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            _ = resp.read(4096)
            if resp.status >= 400:
                raise RuntimeError(f"Cloud Run probe returned HTTP {resp.status}")
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
    sorted_ms = sorted(latencies_ms)
    p99_idx = min(len(sorted_ms) - 1, max(0, math.ceil(0.99 * len(sorted_ms)) - 1))
    return {
        "evidence_tag": "MEASURED_LIVE",
        "samples": len(sorted_ms),
        "cold_first_ms": round(latencies_ms[0], 3),
        "p50_ms": round(statistics.median(sorted_ms), 3),
        "p99_ms": round(sorted_ms[p99_idx], 3),
    }


def evaluate_layer1_compute(
    *,
    gce_catalog: Sequence[GceMachineSpec] = DEFAULT_GCE_CATALOG,
    cloud_run_matrix: Sequence[CloudRunProfile] = DEFAULT_CLOUD_RUN_MATRIX,
    workload_min_ram_gb: float = 2.0,
    reference_qps: float = 50.0,
) -> dict[str, object]:
    """Evaluate Layer 1 compute unit economics across GCE x86/ARM64 + Cloud Run + break-even QPS."""
    gce_rows: list[dict[str, object]] = []
    for spec in gce_catalog:
        viable = spec.ram_gb >= workload_min_ram_gb
        pricing_rows: dict[str, dict[str, float]] = {}
        pricing_models: tuple[PricingModel, ...] = ("on_demand", "spot", "cud_1y", "cud_3y")
        for p_model in pricing_models:
            usd_hr = spec.rate_for(p_model)
            usd_sec = usd_hr / SECONDS_PER_HOUR
            ops_per_dollar_sec = spec.measured_ops_per_sec / max(usd_sec, 1e-12)
            qps_per_dollar_hr = spec.target_qps / max(usd_hr, 1e-12)
            p99_weighted_cost = spec.p99_ms_at_target_qps * usd_hr
            pricing_rows[p_model] = {
                "usd_per_hour": round(usd_hr, 6),
                "usd_per_month": round(usd_hr * HOURS_PER_MONTH, 2),
                "ops_per_dollar_second": round(ops_per_dollar_sec, 2),
                "target_qps_per_dollar_hr": round(qps_per_dollar_hr, 2),
                "p99_ms_at_target_qps": spec.p99_ms_at_target_qps,
                "p99_ms_times_usd_hr": round(p99_weighted_cost, 4),
            }
        gce_rows.append(
            {
                "machine_type": spec.machine_type,
                "family": spec.family,
                "arch": spec.arch,
                "vcpus": spec.vcpus,
                "ram_gb": spec.ram_gb,
                "meets_min_ram_tier": viable,
                "measured_ops_per_sec": spec.measured_ops_per_sec,
                "evidence_tag": spec.evidence_tag,
                "pricing": pricing_rows,
            }
        )

    cr_rows: list[dict[str, object]] = []
    for prof in cloud_run_matrix:
        usd_hr = compute_cloud_run_hourly_usd(prof, qps=reference_qps)
        usd_sec = max(usd_hr / SECONDS_PER_HOUR, 1e-12)
        breakeven_vs_gce: dict[str, float | None] = {}
        for spec in gce_catalog:
            breakeven_vs_gce[f"{spec.machine_type}:spot"] = compute_cloud_run_vs_gce_breakeven_qps(
                prof, spec, pricing_model="spot"
            )
            breakeven_vs_gce[f"{spec.machine_type}:on_demand"] = compute_cloud_run_vs_gce_breakeven_qps(
                prof, spec, pricing_model="on_demand"
            )
        cr_rows.append(
            {
                "memory_label": prof.memory_label,
                "memory_gib": prof.memory_gib,
                "vcpus": prof.vcpus,
                "min_instances": prof.min_instances,
                "billing_mode": prof.billing_mode,
                "concurrency": prof.concurrency,
                "meets_min_ram_tier": prof.memory_gib >= workload_min_ram_gb,
                "cold_start_p50_ms": prof.cold_start_p50_ms,
                "cold_start_p99_ms": prof.cold_start_p99_ms,
                "p99_ms_at_target_qps": prof.p99_ms_at_target_qps,
                "reference_qps": reference_qps,
                "usd_per_hour_at_ref_qps": round(usd_hr, 6),
                "ops_per_dollar_second": round(prof.measured_ops_per_sec / usd_sec, 2),
                "breakeven_qps_vs_gce": breakeven_vs_gce,
                "evidence_tag": prof.evidence_tag,
            }
        )

    viable_gce = [r for r in gce_rows if r["meets_min_ram_tier"]]
    min_ram_gb_gce = min((float(cast(float, r["ram_gb"])) for r in viable_gce), default=0.0)
    viable_cr = [r for r in cr_rows if r["meets_min_ram_tier"]]
    min_ram_gib_cr = min((float(cast(float, r["memory_gib"])) for r in viable_cr), default=0.0)

    return {
        "layer": "L1_COMPUTE_COST_PERFORMANCE",
        "workload_min_ram_gb": workload_min_ram_gb,
        "min_viable_ram_tier": {"gce_ram_gb": min_ram_gb_gce, "cloud_run_ram_gib": min_ram_gib_cr},
        "gce_profiles": gce_rows,
        "cloud_run_profiles": cr_rows,
    }


# ---------------------------------------------------------------------------
# Layer 2: Hidden Cloud Cost Telemetry
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class HiddenCostInputs:
    """Monthly/campaign hidden cloud telemetry parameters."""

    gcs_and_ar_transfer_gb: float = 250.0
    cross_zone_vpc_gb: float = 120.0
    active_vm_hours: float = 200.0
    runs_per_month: int = 80
    vm_hourly_usd: float = 0.1440  # e.g., c4-standard-8 Spot
    cold_install_seconds: float = 900.0
    golden_image_boot_seconds: float = 45.0
    boot_disk_gb: float = 100.0
    local_ssd_gb: float = 375.0
    logging_ingested_gib: float = 85.0
    monitoring_ingested_mib: float = 40.0


DEFAULT_HIDDEN_COST_INPUTS: Final[HiddenCostInputs] = HiddenCostInputs()


def evaluate_layer2_hidden_costs(inputs: HiddenCostInputs = DEFAULT_HIDDEN_COST_INPUTS) -> dict[str, object]:
    """Compute Layer 2 hidden cloud costs: NAT vs PGA, cross-zone egress, disks, cold boot burn, logs."""
    nat_data_usd = inputs.gcs_and_ar_transfer_gb * CLOUD_NAT_DATA_USD_PER_GB
    nat_gateway_usd = inputs.active_vm_hours * CLOUD_NAT_GATEWAY_USD_PER_VM_HOUR
    nat_total_usd = nat_data_usd + nat_gateway_usd
    pga_total_usd = inputs.gcs_and_ar_transfer_gb * PRIVATE_GOOGLE_ACCESS_USD_PER_GB
    pga_savings_usd = nat_total_usd - pga_total_usd

    cross_zone_usd = inputs.cross_zone_vpc_gb * CROSS_ZONE_VPC_EGRESS_USD_PER_GB
    single_zone_usd = inputs.cross_zone_vpc_gb * SINGLE_ZONE_VPC_EGRESS_USD_PER_GB

    disk_monthly_usd = {
        "pd_balanced": round(inputs.boot_disk_gb * PD_BALANCED_USD_PER_GB_MONTH, 4),
        "pd_ssd": round(inputs.boot_disk_gb * PD_SSD_USD_PER_GB_MONTH, 4),
        "hyperdisk_balanced": round(inputs.boot_disk_gb * HYPERDISK_BALANCED_USD_PER_GB_MONTH, 4),
        "local_ssd_375gb": round(inputs.local_ssd_gb * LOCAL_SSD_USD_PER_GB_MONTH, 4),
    }

    cold_burn_per_run_usd = (inputs.cold_install_seconds / SECONDS_PER_HOUR) * inputs.vm_hourly_usd
    golden_boot_per_run_usd = (inputs.golden_image_boot_seconds / SECONDS_PER_HOUR) * inputs.vm_hourly_usd
    cold_burn_monthly_usd = cold_burn_per_run_usd * inputs.runs_per_month
    golden_boot_monthly_usd = golden_boot_per_run_usd * inputs.runs_per_month
    golden_savings_monthly_usd = cold_burn_monthly_usd - golden_boot_monthly_usd

    billable_log_gib = max(0.0, inputs.logging_ingested_gib - CLOUD_LOGGING_FREE_GIB_MONTH)
    logging_usd = billable_log_gib * CLOUD_LOGGING_USD_PER_GIB
    monitoring_usd = inputs.monitoring_ingested_mib * CLOUD_MONITORING_USD_PER_MIB

    return {
        "layer": "L2_HIDDEN_CLOUD_COST_TELEMETRY",
        "evidence_tag": "MODELED_FROM_PUBLISHED_PRICING",
        "nat_vs_private_google_access": {
            "transfer_gb": inputs.gcs_and_ar_transfer_gb,
            "cloud_nat_usd": round(nat_total_usd, 4),
            "private_google_access_usd": round(pga_total_usd, 4),
            "pga_savings_usd": round(pga_savings_usd, 4),
        },
        "vpc_egress": {
            "transfer_gb": inputs.cross_zone_vpc_gb,
            "cross_zone_usd": round(cross_zone_usd, 4),
            "single_zone_usd": round(single_zone_usd, 4),
            "single_zone_savings_usd": round(cross_zone_usd - single_zone_usd, 4),
        },
        "storage_tiers_monthly_usd": disk_monthly_usd,
        "golden_image_vs_cold_install": {
            "runs_per_month": inputs.runs_per_month,
            "cold_install_seconds": inputs.cold_install_seconds,
            "golden_image_boot_seconds": inputs.golden_image_boot_seconds,
            "cold_burn_per_run_usd": round(cold_burn_per_run_usd, 6),
            "golden_boot_per_run_usd": round(golden_boot_per_run_usd, 6),
            "cold_burn_monthly_usd": round(cold_burn_monthly_usd, 4),
            "golden_boot_monthly_usd": round(golden_boot_monthly_usd, 4),
            "golden_image_savings_monthly_usd": round(golden_savings_monthly_usd, 4),
        },
        "observability_monthly_usd": {
            "cloud_logging_usd": round(logging_usd, 4),
            "cloud_monitoring_usd": round(monitoring_usd, 4),
            "total_observability_usd": round(logging_usd + monitoring_usd, 4),
        },
    }


# ---------------------------------------------------------------------------
# Layer 3: LLM / Context-Governor & Prompt-Cache Pareto Frontier
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ContextGovernorPoint:
    """One operating point on the LLM context-governor / prompt-cache quality-cost plane."""

    strategy_id: str
    prefix_tokens: int
    dynamic_input_tokens: int
    output_tokens: int
    cache_hit_ratio: float
    recall_at_k: float
    ndcg_at_10: float
    turns_per_session: int = 20


DEFAULT_CONTEXT_GOVERNOR_POINTS: Final[tuple[ContextGovernorPoint, ...]] = (
    ContextGovernorPoint("full_replay_uncached", 24_000, 1_200, 450, 0.00, 0.94, 0.89),
    ContextGovernorPoint("stable_prefix_cached_50pct", 24_000, 1_200, 450, 0.50, 0.94, 0.89),
    ContextGovernorPoint("stable_prefix_cached_85pct", 24_000, 1_200, 450, 0.85, 0.94, 0.89),
    ContextGovernorPoint("hypergraph_governed_cached", 8_000, 900, 400, 0.85, 0.92, 0.88),
    ContextGovernorPoint("aggressive_compaction_cached", 3_500, 700, 350, 0.80, 0.83, 0.78),
)


def compute_pareto_frontier(points: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    """Extract non-dominated `(usd_per_1k_turns [min], recall_at_k [max], ndcg_at_10 [max])` points."""
    frontier: list[dict[str, object]] = []
    for idx, cand in enumerate(points):
        c_cost = float(cast(float, cand["usd_per_1k_turns"]))
        c_rec = float(cast(float, cand["recall_at_k"]))
        c_ndcg = float(cast(float, cand["ndcg_at_10"]))
        dominated = False
        for jdx, other in enumerate(points):
            if idx == jdx:
                continue
            o_cost = float(cast(float, other["usd_per_1k_turns"]))
            o_rec = float(cast(float, other["recall_at_k"]))
            o_ndcg = float(cast(float, other["ndcg_at_10"]))
            no_worse = o_cost <= c_cost and o_rec >= c_rec and o_ndcg >= c_ndcg
            strictly_better = o_cost < c_cost or o_rec > c_rec or o_ndcg > c_ndcg
            if no_worse and strictly_better:
                dominated = True
                break
        if not dominated:
            frontier.append(dict(cand))
    return sorted(frontier, key=lambda item: float(cast(float, item["usd_per_1k_turns"])))


def evaluate_layer3_llm_context_pareto(
    *,
    pricing: CachePricing | None = None,
    points: Sequence[ContextGovernorPoint] = DEFAULT_CONTEXT_GOVERNOR_POINTS,
) -> dict[str, object]:
    """Evaluate Layer 3 `$/1k agent turns` vs `Recall@K` / `NDCG@10` integrating cache_economics + cost_budget."""
    model_pricing = pricing or CachePricing(
        provider="openai",
        model="gpt-5.4",
        input_usd_per_million=2.50,
        cached_input_usd_per_million=0.25,
        cache_write_usd_per_million=2.50,
        output_usd_per_million=10.00,
        ttl_hours=0.5,
    )
    schedule = CostSchedule(
        input_per_1m_tokens_nd=round(model_pricing.input_usd_per_million * NANODOLLARS_PER_DOLLAR),
        cached_input_per_1m_tokens_nd=round(
            (model_pricing.cached_input_usd_per_million or model_pricing.input_usd_per_million) * NANODOLLARS_PER_DOLLAR
        ),
        output_per_1m_tokens_nd=round((model_pricing.output_usd_per_million or 0.0) * NANODOLLARS_PER_DOLLAR),
    )
    compactor = EconomicContextCompaction(model_pricing, safety_margin=0.10)

    evaluated: list[dict[str, object]] = []
    for pt in points:
        # Derive deterministic stable prompt plan key via CachePromptPlan
        plan = CachePromptPlan.from_parts(
            provider=model_pricing.provider,
            model=model_pricing.model,
            namespace=f"tco:{pt.strategy_id}",
            stable_prefix=f"AEGIS-GOVERNOR-{pt.strategy_id}-{pt.prefix_tokens}",
            dynamic_suffix="turn-query",
        )
        expected_writes = 1 if pt.cache_hit_ratio > 0 else 0
        expected_reads = min(
            pt.turns_per_session - expected_writes,
            round((pt.turns_per_session - expected_writes) * pt.cache_hit_ratio),
        )
        cache_est = estimate_cache_cost(
            model_pricing,
            prefix_tokens=pt.prefix_tokens,
            expected_requests=pt.turns_per_session,
            expected_cached_reads=expected_reads,
            expected_cache_writes=expected_writes,
        )

        # Verify integer nanodollar accounting via CostBudgetController across 1,000 turns
        turns_1k = 1_000
        sessions_per_1k = max(1, turns_1k // max(1, pt.turns_per_session))
        total_cached_prefix_tokens = sessions_per_1k * expected_reads * pt.prefix_tokens
        total_input_tokens = turns_1k * (pt.prefix_tokens + pt.dynamic_input_tokens)
        total_output_tokens = turns_1k * pt.output_tokens

        budget_ctrl = CostBudgetController(cap_nd=1_000 * NANODOLLARS_PER_DOLLAR)
        usage = UsageTelemetry(
            input_tokens=total_input_tokens,
            cached_input_tokens=total_cached_prefix_tokens,
            output_tokens=total_output_tokens,
        )
        est_nd = max(1, usage.compute_cost_nd(schedule))
        res = budget_ctrl.reserve_before_hunt(f"l3-{pt.strategy_id}", est_nd)
        actual_nd = budget_ctrl.settle(res, usage=usage, schedule=schedule)
        usd_per_1k_turns = actual_nd / NANODOLLARS_PER_DOLLAR

        compact_dec = compactor.decide(
            current_context_tokens=pt.prefix_tokens,
            future_requests=pt.turns_per_session,
            compaction_input_tokens=pt.prefix_tokens,
            compaction_output_tokens=max(1_000, pt.prefix_tokens // 4),
            cache_reads_after_compaction=max(0, pt.turns_per_session - 2),
        )
        evaluated.append(
            {
                "strategy_id": pt.strategy_id,
                "cache_key": plan.cache_key,
                "prefix_tokens": pt.prefix_tokens,
                "cache_hit_ratio": pt.cache_hit_ratio,
                "recall_at_k": pt.recall_at_k,
                "ndcg_at_10": pt.ndcg_at_10,
                "usd_per_1k_turns": round(usd_per_1k_turns, 4),
                "cost_nanodollars_1k_turns": actual_nd,
                "session_prefix_savings_usd": round(cache_est.savings_usd, 6),
                "cache_break_even_requests": cache_est.break_even_requests,
                "cache_worthwhile": cache_est.cache_worthwhile,
                "compaction_recommended": compact_dec.compact,
                "evidence_tag": "MODELED_FROM_PUBLISHED_PRICING",
            }
        )

    frontier = compute_pareto_frontier(evaluated)
    return {
        "layer": "L3_LLM_CONTEXT_GOVERNOR_PARETO",
        "provider": model_pricing.provider,
        "model": model_pricing.model,
        "evaluated_strategies": evaluated,
        "pareto_frontier_ids": [str(item["strategy_id"]) for item in frontier],
        "pareto_frontier": frontier,
    }


# ---------------------------------------------------------------------------
# Layer 4: Managed Services (GKE Autopilot / Cloud SQL / Memorystore)
# STRICTLY tagged PRICE_MODELED_FROM_MEASURED_LOAD (NEVER MEASURED_LIVE!)
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Layer4ManagedServiceEstimate:
    """Managed cloud service cost model strictly tagged PRICE_MODELED_FROM_MEASURED_LOAD."""

    service_id: str
    service_name: str
    topology: str
    monthly_usd: float
    usd_per_1k_ops: float
    assumptions: str
    evidence_tag: Literal["PRICE_MODELED_FROM_MEASURED_LOAD"] = "PRICE_MODELED_FROM_MEASURED_LOAD"
    measured_live: Literal[False] = False

    def __post_init__(self) -> None:
        if self.evidence_tag != "PRICE_MODELED_FROM_MEASURED_LOAD":
            raise ValueError("Layer 4 managed services MUST be tagged PRICE_MODELED_FROM_MEASURED_LOAD")
        if self.measured_live is not False:
            raise ValueError("Layer 4 managed services MUST NEVER claim measured_live=True")

    def as_dict(self) -> dict[str, object]:
        return {
            "service_id": self.service_id,
            "service_name": self.service_name,
            "topology": self.topology,
            "monthly_usd": round(self.monthly_usd, 2),
            "usd_per_1k_ops": round(self.usd_per_1k_ops, 6),
            "assumptions": self.assumptions,
            "evidence_tag": self.evidence_tag,
            "measured_live": self.measured_live,
        }


def evaluate_layer4_managed_services(
    *,
    measured_ops_per_sec: float = 200.0,
    vcpus: float = 4.0,
    ram_gib: float = 16.0,
    storage_gb: float = 100.0,
    redis_gib: float = 4.0,
) -> dict[str, object]:
    """Compute Layer 4 GKE Autopilot, Cloud SQL, and Memorystore TCO (strictly price-modeled)."""
    monthly_ops = max(1.0, measured_ops_per_sec * SECONDS_PER_MONTH)
    k_ops = monthly_ops / 1_000.0

    # GKE Autopilot us-central1: $0.0445/vCPU-hr + $0.0049225/GiB-hr + $0.10/hr cluster mgmt
    gke_monthly = (vcpus * 0.0445 + ram_gib * 0.0049225 + 0.10) * HOURS_PER_MONTH
    # Cloud SQL Postgres us-central1: zonal ($0.0413/vCPU-hr + $0.0070/GiB-hr) + SSD ($0.17/GB-mo)
    sql_zonal_monthly = (vcpus * 0.0413 + ram_gib * 0.0070) * HOURS_PER_MONTH + storage_gb * PD_SSD_USD_PER_GB_MONTH
    sql_ha_monthly = sql_zonal_monthly * 2.0
    # Memorystore for Redis us-central1: Basic M2 ($0.049/GiB-hr) vs Standard HA ($0.065/GiB-hr)
    redis_basic_monthly = redis_gib * 0.049 * HOURS_PER_MONTH
    redis_ha_monthly = redis_gib * 0.065 * HOURS_PER_MONTH

    services = (
        Layer4ManagedServiceEstimate(
            service_id="gke_autopilot",
            service_name="GKE Autopilot",
            topology=f"{vcpus:.0f} vCPU / {ram_gib:.0f} GiB pod request + regional control plane",
            monthly_usd=gke_monthly,
            usd_per_1k_ops=gke_monthly / k_ops,
            assumptions="us-central1 general-purpose Autopilot rates applied to measured load profile",
        ),
        Layer4ManagedServiceEstimate(
            service_id="cloud_sql_zonal",
            service_name="Cloud SQL (PostgreSQL Zonal)",
            topology=f"{vcpus:.0f} vCPU / {ram_gib:.0f} GiB RAM / {storage_gb:.0f} GB SSD",
            monthly_usd=sql_zonal_monthly,
            usd_per_1k_ops=sql_zonal_monthly / k_ops,
            assumptions="us-central1 zonal Enterprise pricing applied to measured load profile",
        ),
        Layer4ManagedServiceEstimate(
            service_id="cloud_sql_ha",
            service_name="Cloud SQL (PostgreSQL Regional HA)",
            topology=f"HA 2x ({vcpus:.0f} vCPU / {ram_gib:.0f} GiB RAM / {storage_gb:.0f} GB SSD)",
            monthly_usd=sql_ha_monthly,
            usd_per_1k_ops=sql_ha_monthly / k_ops,
            assumptions="us-central1 regional HA pricing applied to measured load profile",
        ),
        Layer4ManagedServiceEstimate(
            service_id="memorystore_basic",
            service_name="Memorystore for Redis (Basic)",
            topology=f"{redis_gib:.0f} GiB Basic tier",
            monthly_usd=redis_basic_monthly,
            usd_per_1k_ops=redis_basic_monthly / k_ops,
            assumptions="us-central1 Basic M2 GiB-hour pricing applied to measured load profile",
        ),
        Layer4ManagedServiceEstimate(
            service_id="memorystore_ha",
            service_name="Memorystore for Redis (Standard HA)",
            topology=f"{redis_gib:.0f} GiB Standard HA tier",
            monthly_usd=redis_ha_monthly,
            usd_per_1k_ops=redis_ha_monthly / k_ops,
            assumptions="us-central1 Standard HA GiB-hour pricing applied to measured load profile",
        ),
    )

    return {
        "layer": "L4_MANAGED_SERVICES_COMPARISON",
        "evidence_tag": "PRICE_MODELED_FROM_MEASURED_LOAD",
        "measured_live": False,
        "measured_ops_per_sec_input": measured_ops_per_sec,
        "services": [svc.as_dict() for svc in services],
    }


# ---------------------------------------------------------------------------
# Unified 4-Layer Report Generator & Markdown Renderer
# ---------------------------------------------------------------------------


def generate_cloud_tco_report(
    *,
    workload_min_ram_gb: float = 2.0,
    reference_qps: float = 50.0,
    hidden_inputs: HiddenCostInputs = DEFAULT_HIDDEN_COST_INPUTS,
    llm_pricing: CachePricing | None = None,
    layer4_ops_per_sec: float = 200.0,
) -> dict[str, object]:
    """Generate complete 4-layer Cloud TCO & Unit-Economics JSON report."""
    l1 = evaluate_layer1_compute(workload_min_ram_gb=workload_min_ram_gb, reference_qps=reference_qps)
    l2 = evaluate_layer2_hidden_costs(hidden_inputs)
    l3 = evaluate_layer3_llm_context_pareto(pricing=llm_pricing)
    l4 = evaluate_layer4_managed_services(measured_ops_per_sec=layer4_ops_per_sec)
    return {
        "schema": CLOUD_TCO_SCHEMA_V1,
        "truth_claim": False,
        "generated_at_utc": datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "layer1_compute": l1,
        "layer2_hidden_costs": l2,
        "layer3_llm_pareto": l3,
        "layer4_managed_services": l4,
    }


def render_cloud_tco_markdown(report: Mapping[str, object]) -> str:
    """Render concise Markdown summary of all 4 Cloud TCO layers with explicit evidence labels."""
    l1 = cast(Mapping[str, Any], report["layer1_compute"])
    l2 = cast(Mapping[str, Any], report["layer2_hidden_costs"])
    l3 = cast(Mapping[str, Any], report["layer3_llm_pareto"])
    l4 = cast(Mapping[str, Any], report["layer4_managed_services"])

    lines = [
        "# AEGIS 4-Layer Cloud TCO & Unit-Economics Report",
        "",
        f"- Schema: `{report['schema']}`",
        f"- Generated UTC: `{report['generated_at_utc']}`",
        "",
        "## Layer 1 — Compute Cost-Performance (GCE x86/ARM64 & Cloud Run)",
        "",
        "| Machine | Arch | vCPU / RAM | Spot $/hr | On-Demand $/hr | 1y CUD $/hr | 3y CUD $/hr | Spot ops/($·s) | Tag |",
        "|---|---|---|---:|---:|---:|---:|---:|---|",
    ]
    for row in cast(list[dict[str, Any]], l1["gce_profiles"]):
        p = row["pricing"]
        lines.append(
            f"| `{row['machine_type']}` | {row['arch']} | {row['vcpus']} / {row['ram_gb']:.0f} GB | "
            f"${p['spot']['usd_per_hour']:.4f} | ${p['on_demand']['usd_per_hour']:.4f} | "
            f"${p['cud_1y']['usd_per_hour']:.4f} | ${p['cud_3y']['usd_per_hour']:.4f} | "
            f"{p['spot']['ops_per_dollar_second']:,.0f} | `{row['evidence_tag']}` |"
        )

    lines.extend(
        [
            "",
            "### Layer 1b — Cloud Run Matrix & Break-Even QPS vs GCE",
            "",
            "| Tier | Min-Inst | Billing | Conc | Cold p50/p99 (ms) | $/hr @ ref QPS | Break-Even vs `c4a-standard-8` Spot (QPS) |",
            "|---|---|---|---:|---|---:|---:|",
        ]
    )
    for row in cast(list[dict[str, Any]], l1["cloud_run_profiles"]):
        be = row["breakeven_qps_vs_gce"].get("c4a-standard-8:spot")
        be_str = f"{be:.1f}" if isinstance(be, (int, float)) else ">5000"
        lines.append(
            f"| `{row['memory_label']} / {row['vcpus']}vCPU` | {row['min_instances']} | `{row['billing_mode']}` | "
            f"{row['concurrency']} | {row['cold_start_p50_ms']:.0f}/{row['cold_start_p99_ms']:.0f} | "
            f"${row['usd_per_hour_at_ref_qps']:.4f} | {be_str} |"
        )

    nat = l2["nat_vs_private_google_access"]
    vpc = l2["vpc_egress"]
    boot = l2["golden_image_vs_cold_install"]
    obs = l2["observability_monthly_usd"]
    lines.extend(
        [
            "",
            "## Layer 2 — Hidden Cloud Cost Telemetry",
            "",
            f"- **Cloud NAT vs Private Google Access**: NAT `${nat['cloud_nat_usd']:.2f}` vs PGA `${nat['private_google_access_usd']:.2f}` (savings `${nat['pga_savings_usd']:.2f}`)",
            f"- **VPC Cross-Zone vs Single-Zone**: cross-zone `${vpc['cross_zone_usd']:.2f}` vs single-zone `${vpc['single_zone_usd']:.2f}`",
            f"- **Golden Image vs 15-min Cold Install**: cold burn `${boot['cold_burn_monthly_usd']:.2f}/mo` vs golden `${boot['golden_boot_monthly_usd']:.2f}/mo` (savings `${boot['golden_image_savings_monthly_usd']:.2f}/mo`)",
            f"- **Observability (Logging + Monitoring)**: `${obs['total_observability_usd']:.2f}/mo`",
            "",
            "## Layer 3 — LLM Context-Governor & Prompt-Cache Pareto Frontier",
            "",
            "| Strategy | Hit Ratio | $/1k Turns | Recall@K | NDCG@10 | Pareto Frontier |",
            "|---|---:|---:|---:|---:|---|",
        ]
    )
    frontier_set = set(cast(list[str], l3["pareto_frontier_ids"]))
    for row in cast(list[dict[str, Any]], l3["evaluated_strategies"]):
        mark = "YES" if row["strategy_id"] in frontier_set else "dominated"
        lines.append(
            f"| `{row['strategy_id']}` | {row['cache_hit_ratio']:.0%} | ${row['usd_per_1k_turns']:.2f} | "
            f"{row['recall_at_k']:.2f} | {row['ndcg_at_10']:.2f} | {mark} |"
        )

    lines.extend(
        [
            "",
            "## Layer 4 — Managed Services Comparison (`PRICE_MODELED_FROM_MEASURED_LOAD`)",
            "",
            "| Service | Topology | Monthly USD | $/1k ops | Evidence Tag |",
            "|---|---|---:|---:|---|",
        ]
    )
    lines.extend(
        f"| {svc['service_name']} | {svc['topology']} | ${svc['monthly_usd']:.2f} | "
        f"${svc['usd_per_1k_ops']:.6f} | `{svc['evidence_tag']}` |"
        for svc in cast(list[dict[str, Any]], l4["services"])
    )
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--min-ram-gb", type=float, default=2.0)
    parser.add_argument("--reference-qps", type=float, default=50.0)
    parser.add_argument("--layer4-ops-per-sec", type=float, default=200.0)
    parser.add_argument("--output-json", default="", help="Optional path to write JSON report")
    parser.add_argument("--output-md", default="", help="Optional path to write Markdown summary")
    args = parser.parse_args(list(argv) if argv is not None else None)

    report = generate_cloud_tco_report(
        workload_min_ram_gb=args.min_ram_gb,
        reference_qps=args.reference_qps,
        layer4_ops_per_sec=args.layer4_ops_per_sec,
    )
    if args.output_json:
        p_json = Path(args.output_json)
        p_json.parent.mkdir(parents=True, exist_ok=True)
        p_json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.output_md:
        p_md = Path(args.output_md)
        p_md.parent.mkdir(parents=True, exist_ok=True)
        p_md.write_text(render_cloud_tco_markdown(report), encoding="utf-8")
    print(
        json.dumps(
            {
                "schema": report["schema"],
                "layer3_pareto_frontier": cast(dict[str, Any], report["layer3_llm_pareto"])["pareto_frontier_ids"],
                "layer4_evidence_tag": cast(dict[str, Any], report["layer4_managed_services"])["evidence_tag"],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
