"""Strict, contamination-aware benchmark primitives (`V2` compat + `aegis-bench-protocol-v3`)."""

from __future__ import annotations

import contextlib
import ctypes
import json
import locale
import math
import os
import platform
import queue
import statistics
import subprocess
import sys
import threading
import time
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field, is_dataclass, replace
from hashlib import blake2b
from pathlib import Path
from typing import Any, Literal, cast


DEFAULT_BOOTSTRAP_RESAMPLES: int = 10_000
MIN_DEV_BOOTSTRAP_RESAMPLES: int = 2_000
JACKKNIFE_BLOCK_COUNT: int = 50
PAIRED_BENCHMARK_ARTIFACT_HASH_SCHEMA = "aegis-paired-v3-observations-v1"
STATS_ENGINE_RUST: str = "rust_aegis_bench"
STATS_ENGINE_PYTHON: str = "python_fallback"
HDR_MAX_VALUE_NS: int = 60_000_000_000
_HDR_SUB_BUCKET_HALF_COUNT: int = 1024
_HDR_SUB_BUCKET_COUNT: int = 2048
_HDR_BUCKET_COUNT: int = 26
_HDR_TOTAL_SLOTS: int = _HDR_SUB_BUCKET_COUNT + _HDR_BUCKET_COUNT * _HDR_SUB_BUCKET_HALF_COUNT

_U64_MASK: int = 0xFFFF_FFFF_FFFF_FFFF
_U64_MOD: int = 1 << 64
_TWO_POW_53: float = float(1 << 53)
_TRIAL_STATUSES = frozenset({"SUCCESS", "FAIL", "TIMEOUT", "REFUSAL", "CANCELLED", "ERROR"})


def _is_exact_int(value: Any) -> bool:
    """Accept integer metadata without allowing bool-as-int coercion."""

    return type(value) is int


def _is_finite_real(value: Any) -> bool:
    """Accept only finite JSON-like numeric values, never bool or strings."""

    if type(value) not in (int, float) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(float(value))
    except OverflowError, TypeError, ValueError:
        return False


def _digest(value: Any) -> str:
    payload = asdict(cast(Any, value)) if is_dataclass(value) else value
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return blake2b(encoded, digest_size=32).hexdigest()


def _force_python_stats_engine() -> bool:
    raw = os.environ.get("AEGIS_BENCH_FORCE_PYTHON", "").strip().casefold()
    return raw in {"1", "true", "yes", "on"}


def _load_native_bench_module() -> Any | None:
    if _force_python_stats_engine():
        return None
    top = sys.modules.get("aegis_nerve")
    if top is not None:
        return cast(Any, top)
    pkg = sys.modules.get("aegis_cognition.aegis_nerve")
    if pkg is not None:
        return cast(Any, pkg)
    try:
        from . import aegis_nerve  # type: ignore[attr-defined]

        return cast(Any, aegis_nerve)
    except ImportError:
        try:
            import aegis_nerve  # type: ignore[import-not-found]

            return cast(Any, aegis_nerve)
        except ImportError:
            return None


def _native_bench_fn(name: str) -> Callable[..., str] | None:
    mod = _load_native_bench_module()
    if mod is None:
        return None
    fn = getattr(mod, name, None)
    return cast(Callable[..., str], fn) if callable(fn) else None


def get_benchmark_stats_engine() -> str:
    """Return the active benchmark statistics engine (`rust_aegis_bench` or `python_fallback`)."""

    required = (
        "aegis_bench_bca_ci_json",
        "aegis_bench_evaluate_paired_v3_json",
        "aegis_bench_holm_bonferroni_json",
    )
    if all(_native_bench_fn(name) is not None for name in required):
        return STATS_ENGINE_RUST
    return STATS_ENGINE_PYTHON


# ---------------------------------------------------------------------------
# Deterministic PRNG, Quantiles, Normal CDF / Inverse CDF
# ---------------------------------------------------------------------------


def splitmix64_next(state: int) -> tuple[int, int]:
    """Advance SplitMix64 state and return ``(next_state, u64_value)``."""

    next_state = (state + 0x9E37_79B9_7F4A_7C15) & _U64_MASK
    z = next_state
    z = ((z ^ (z >> 30)) * 0xBF58_476D_1CE4_E5B9) & _U64_MASK
    z = ((z ^ (z >> 27)) * 0x94D0_49BB_1331_11EB) & _U64_MASK
    z = (z ^ (z >> 31)) & _U64_MASK
    return next_state, z


def lemire_bounded_index(state: int, bound: int) -> tuple[int, int]:
    """Sample unbiased integer in ``[0, bound)`` using Lemire's method."""

    if bound <= 1:
        return state, 0
    s = bound
    next_state, x = splitmix64_next(state)
    m = x * s
    low = m & _U64_MASK
    if low < s:
        t = (_U64_MOD - s) % s
        while low < t:
            next_state, x = splitmix64_next(next_state)
            m = x * s
            low = m & _U64_MASK
    return next_state, m >> 64


def uniform_open0_closed1(state: int) -> tuple[int, float]:
    """Return ``(next_state, U)`` with ``U`` strictly in ``(0, 1]``."""

    next_state, val = splitmix64_next(state)
    top53 = (val >> 11) + 1
    return next_state, top53 / _TWO_POW_53


def seed_from_label(label: str, length: int, base_seed: int = 0xAE61_5BEE) -> int:
    """Derive a deterministic 64-bit seed from an estimand label and length."""

    state = (base_seed ^ 0xAE61_5BEE_F00D_CAFE ^ ((length * 0x9E37_79B1) & _U64_MASK)) & _U64_MASK
    for byte in label.encode("utf-8"):
        state = (((state << 7) | (state >> 57)) & _U64_MASK) ^ byte
        state = (state * 0xBF58_476D_1CE4_E5B9) & _U64_MASK
    return state


def quantile_type7_sorted(sorted_vals: Sequence[float], q: float) -> float:
    """Hyndman-Fan Type 7 linear interpolation quantile over ascending values."""

    n = len(sorted_vals)
    if n == 0:
        return 0.0
    if n == 1:
        return float(sorted_vals[0])
    clamped = 0.0 if q < 0.0 else (1.0 if q > 1.0 else q)
    pos = clamped * (n - 1)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return float(sorted_vals[lo])
    frac = pos - lo
    return float(sorted_vals[lo]) * (1.0 - frac) + float(sorted_vals[hi]) * frac


def normal_cdf(x: float) -> float:
    """Exact standard normal CDF using ``math.erfc`` without left-tail cancellation."""

    return 0.5 * math.erfc(-x / math.sqrt(2.0))


def normal_inv_cdf(p: float) -> float:
    """High-precision standard normal quantile (Acklam + 2 Newton-Raphson steps)."""

    if p <= 0.0:
        return -math.inf
    if p >= 1.0:
        return math.inf
    if p == 0.5:
        return 0.0

    a = (
        -3.969683028665376e01,
        2.209460984245205e02,
        -2.759285104469687e02,
        1.383577518672690e02,
        -3.066479806614716e01,
        2.506628277459239e00,
    )
    b = (
        -5.447609879822406e01,
        1.615858368580409e02,
        -1.556989798598866e02,
        6.680131188771972e01,
        -1.328068155288572e01,
    )
    c = (
        -7.784894002430293e-03,
        -3.223964580411365e-01,
        -2.400758277161838e00,
        -2.549732539343734e00,
        4.374664141464968e00,
        2.938163982698783e00,
    )
    d = (
        7.784695709041462e-03,
        3.224671290700398e-01,
        2.445134137142996e00,
        3.754408661907416e00,
    )
    p_low = 0.02425
    p_high = 1.0 - p_low
    if p < p_low:
        q = math.sqrt(-2.0 * math.log(p))
        z = (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / (
            (((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0
        )
    elif p <= p_high:
        q = p - 0.5
        r = q * q
        z = (
            (((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5])
            * q
            / (((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1.0)
        )
    else:
        q = math.sqrt(-2.0 * math.log(1.0 - p))
        z = -(((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / (
            (((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0
        )

    inv_sqrt_2pi = 0.3989422804014327
    for _ in range(2):
        err = normal_cdf(z) - p
        pdf = inv_sqrt_2pi * math.exp(-0.5 * z * z)
        if pdf > 1e-300:
            z -= err / pdf
    return z


# ---------------------------------------------------------------------------
# Phase 0 V3 Statistical Types & Engine
# ---------------------------------------------------------------------------

EstimandName = Literal["mean", "p50", "p90", "p95", "p99"]
_ESTIMAND_QUANTILES: dict[EstimandName, float | None] = {
    "mean": None,
    "p50": 0.50,
    "p90": 0.90,
    "p95": 0.95,
    "p99": 0.99,
}


@dataclass(frozen=True)
class BcaConfidenceInterval:
    estimand: str
    estimate: float
    ci_low: float
    ci_high: float
    alpha: float
    resamples: int
    z0_hat: float
    a_hat: float
    ci_method: str
    stats_engine: str = STATS_ENGINE_PYTHON


@dataclass(frozen=True)
class DistributionV3:
    metric_name: str
    sample_count: int
    mean: float
    stddev: float
    minimum: float
    p50: float
    p90: float
    p95: float
    p99: float
    maximum: float
    mean_ci: BcaConfidenceInterval
    p50_ci: BcaConfidenceInterval
    p90_ci: BcaConfidenceInterval
    p95_ci: BcaConfidenceInterval
    p99_ci: BcaConfidenceInterval

    @classmethod
    def from_samples(
        cls,
        metric_name: str,
        samples: Sequence[float],
        *,
        alpha: float = 0.05,
        resamples: int = DEFAULT_BOOTSTRAP_RESAMPLES,
        min_resamples: int = MIN_DEV_BOOTSTRAP_RESAMPLES,
        seed: int = 0xAE61_5BEE,
    ) -> DistributionV3:
        vals = _validate_numeric_samples(metric_name, samples, min_len=2)
        if not _is_finite_real(alpha) or not 0.0 < alpha < 0.5:
            raise ValueError("alpha must be in (0, 0.5)")
        if not _is_exact_int(resamples) or resamples < min_resamples:
            raise ValueError(f"resamples must be an exact integer >= {min_resamples}")
        n = len(vals)
        sorted_vals = sorted(vals)
        mean_val = statistics.fmean(sorted_vals)
        stddev_val = statistics.stdev(sorted_vals) if n > 1 else 0.0
        p50_val = quantile_type7_sorted(sorted_vals, 0.50)
        p90_val = quantile_type7_sorted(sorted_vals, 0.90)
        p95_val = quantile_type7_sorted(sorted_vals, 0.95)
        p99_val = quantile_type7_sorted(sorted_vals, 0.99)
        first = vals[0]
        zero_var = all(v == first for v in vals)

        boot_mean: list[float] = []
        boot_p50: list[float] = []
        boot_p90: list[float] = []
        boot_p95: list[float] = []
        boot_p99: list[float] = []
        if zero_var:
            boot_mean = [mean_val] * resamples
            boot_p50 = [p50_val] * resamples
            boot_p90 = [p90_val] * resamples
            boot_p95 = [p95_val] * resamples
            boot_p99 = [p99_val] * resamples
        else:
            state = seed_from_label(metric_name, n, seed)
            mask = _U64_MASK
            mod = _U64_MOD
            t = (mod - n) % n
            n_float = float(n)
            sorted_fn = sorted
            for _ in range(resamples):
                draw: list[float] = []
                total = 0.0
                for _i in range(n):
                    state = (state + 0x9E37_79B9_7F4A_7C15) & mask
                    z = state
                    z = ((z ^ (z >> 30)) * 0xBF58_476D_1CE4_E5B9) & mask
                    z = ((z ^ (z >> 27)) * 0x94D0_49BB_1331_11EB) & mask
                    x = (z ^ (z >> 31)) & mask
                    m = x * n
                    low = m & mask
                    if low < n:
                        while low < t:
                            state = (state + 0x9E37_79B9_7F4A_7C15) & mask
                            z = state
                            z = ((z ^ (z >> 30)) * 0xBF58_476D_1CE4_E5B9) & mask
                            z = ((z ^ (z >> 27)) * 0x94D0_49BB_1331_11EB) & mask
                            x = (z ^ (z >> 31)) & mask
                            m = x * n
                            low = m & mask
                    v = vals[m >> 64]
                    draw.append(v)
                    total += v
                boot_mean.append(total / n_float)
                draw_sorted = sorted_fn(draw)
                boot_p50.append(quantile_type7_sorted(draw_sorted, 0.50))
                boot_p90.append(quantile_type7_sorted(draw_sorted, 0.90))
                boot_p95.append(quantile_type7_sorted(draw_sorted, 0.95))
                boot_p99.append(quantile_type7_sorted(draw_sorted, 0.99))

        return cls(
            metric_name=metric_name,
            sample_count=n,
            mean=mean_val,
            stddev=stddev_val,
            minimum=sorted_vals[0],
            p50=p50_val,
            p90=p90_val,
            p95=p95_val,
            p99=p99_val,
            maximum=sorted_vals[-1],
            mean_ci=_finalize_bca_interval(
                "mean",
                mean_val,
                boot_mean,
                () if zero_var else _jackknife_single_arm(vals, "mean"),
                alpha,
                zero_var,
            ),
            p50_ci=_finalize_bca_interval(
                "p50",
                p50_val,
                boot_p50,
                () if zero_var else _jackknife_single_arm(vals, "p50"),
                alpha,
                zero_var,
            ),
            p90_ci=_finalize_bca_interval(
                "p90",
                p90_val,
                boot_p90,
                () if zero_var else _jackknife_single_arm(vals, "p90"),
                alpha,
                zero_var,
            ),
            p95_ci=_finalize_bca_interval(
                "p95",
                p95_val,
                boot_p95,
                () if zero_var else _jackknife_single_arm(vals, "p95"),
                alpha,
                zero_var,
            ),
            p99_ci=_finalize_bca_interval(
                "p99",
                p99_val,
                boot_p99,
                () if zero_var else _jackknife_single_arm(vals, "p99"),
                alpha,
                zero_var,
            ),
        )


def _validate_numeric_samples(label: str, samples: Sequence[float], *, min_len: int = 1) -> tuple[float, ...]:
    if not samples:
        raise ValueError(f"{label}: samples must not be empty")
    if len(samples) < min_len:
        raise ValueError(f"{label}: expected at least {min_len} samples, got {len(samples)}")
    out: list[float] = []
    for item in samples:
        if not _is_finite_real(item):
            raise ValueError(f"{label}: samples must all be finite real numbers")
        out.append(float(item))
    return tuple(out)


def _eval_estimand(vals: Sequence[float], estimand: EstimandName) -> float:
    q = _ESTIMAND_QUANTILES[estimand]
    if q is None:
        return statistics.fmean(vals)
    return quantile_type7_sorted(sorted(vals), q)


def _compute_acceleration(jack_vals: Sequence[float]) -> tuple[float, bool]:
    if len(jack_vals) < 2:
        return 0.0, True
    mean_jack = statistics.fmean(jack_vals)
    sum_sq = 0.0
    sum_cube = 0.0
    for val in jack_vals:
        diff = mean_jack - val
        sq = diff * diff
        sum_sq += sq
        sum_cube += sq * diff
    if sum_sq <= 1e-30:
        return 0.0, True
    denom = 6.0 * (sum_sq**1.5)
    if denom <= 1e-30:
        return 0.0, True
    return sum_cube / denom, False


def _jackknife_single_arm(vals: tuple[float, ...], estimand: EstimandName) -> tuple[float, ...]:
    n = len(vals)
    q = _ESTIMAND_QUANTILES[estimand]
    if q is None and n < 200:
        total = math.fsum(vals)
        denom = float(n - 1)
        return tuple((total - val) / denom for val in vals)
    if n < 200:
        return tuple(_eval_estimand(vals[:i] + vals[i + 1 :], estimand) for i in range(n))
    k_blocks = min(JACKKNIFE_BLOCK_COUNT, n)
    out: list[float] = []
    for block_idx in range(k_blocks):
        start = (block_idx * n) // k_blocks
        end = ((block_idx + 1) * n) // k_blocks
        fold = vals[:start] + vals[end:]
        if fold:
            out.append(_eval_estimand(fold, estimand))
    return tuple(out)


def _finalize_bca_interval(
    estimand: str,
    estimate: float,
    boot_replicates: list[float],
    jack_vals: Sequence[float],
    alpha: float,
    zero_variance_input: bool,
) -> BcaConfidenceInterval:
    resamples = len(boot_replicates)
    if zero_variance_input:
        return BcaConfidenceInterval(
            estimand=estimand,
            estimate=estimate,
            ci_low=estimate,
            ci_high=estimate,
            alpha=alpha,
            resamples=resamples,
            z0_hat=0.0,
            a_hat=0.0,
            ci_method="degenerate_zero_variance",
        )

    less = 0
    eq = 0
    for rep in boot_replicates:
        if rep < estimate:
            less += 1
        elif rep == estimate:
            eq += 1
    p0 = (less + 0.5 * eq) / resamples
    eps = 0.5 / (resamples + 1)
    p0_clipped = eps if p0 < eps else (1.0 - eps if p0 > 1.0 - eps else p0)
    z0_hat = normal_inv_cdf(p0_clipped)

    a_hat, zero_accel = _compute_acceleration(jack_vals)
    z_lo = normal_inv_cdf(0.5 * alpha)
    z_hi = normal_inv_cdf(1.0 - 0.5 * alpha)
    denom_lo = 1.0 - a_hat * (z0_hat + z_lo)
    denom_hi = 1.0 - a_hat * (z0_hat + z_hi)
    if denom_lo <= 1e-9 or denom_hi <= 1e-9:
        a_hat = 0.0
        zero_accel = True
        denom_lo = 1.0
        denom_hi = 1.0

    alpha_lo = normal_cdf(z0_hat + (z0_hat + z_lo) / denom_lo)
    alpha_hi = normal_cdf(z0_hat + (z0_hat + z_hi) / denom_hi)
    alpha_lo = eps if alpha_lo < eps else (1.0 - eps if alpha_lo > 1.0 - eps else alpha_lo)
    alpha_hi = eps if alpha_hi < eps else (1.0 - eps if alpha_hi > 1.0 - eps else alpha_hi)
    if alpha_lo > alpha_hi:
        alpha_lo, alpha_hi = alpha_hi, alpha_lo

    boot_sorted = sorted(boot_replicates)
    ci_low = quantile_type7_sorted(boot_sorted, alpha_lo)
    ci_high = quantile_type7_sorted(boot_sorted, alpha_hi)
    if ci_high == ci_low and boot_sorted[-1] > boot_sorted[0]:
        fallback_lo = quantile_type7_sorted(boot_sorted, 0.5 * alpha)
        fallback_hi = quantile_type7_sorted(boot_sorted, 1.0 - 0.5 * alpha)
        if fallback_hi > fallback_lo:
            ci_low, ci_high = fallback_lo, fallback_hi
        else:
            ci_low, ci_high = boot_sorted[0], boot_sorted[-1]

    return BcaConfidenceInterval(
        estimand=estimand,
        estimate=estimate,
        ci_low=min(ci_low, ci_high),
        ci_high=max(ci_low, ci_high),
        alpha=alpha,
        resamples=resamples,
        z0_hat=z0_hat,
        a_hat=a_hat,
        ci_method="bc_zero_accel" if zero_accel else "bca",
    )


def _bca_from_native_dict(doc: dict[str, Any], *, default_engine: str = STATS_ENGINE_RUST) -> BcaConfidenceInterval:
    return BcaConfidenceInterval(
        estimand=str(doc["estimand"]),
        estimate=float(doc["estimate"]),
        ci_low=float(doc["ci_low"]),
        ci_high=float(doc["ci_high"]),
        alpha=float(doc["alpha"]),
        resamples=int(doc["resamples"]),
        z0_hat=float(doc["z0_hat"]),
        a_hat=float(doc["a_hat"]),
        ci_method=str(doc["ci_method"]),
        stats_engine=str(doc.get("stats_engine") or default_engine),
    )


def _distribution_from_native_dict(doc: dict[str, Any], *, engine: str) -> DistributionV3:
    return DistributionV3(
        metric_name=str(doc["metric_name"]),
        sample_count=int(doc["sample_count"]),
        mean=float(doc["mean_ns"]),
        stddev=float(doc["stddev_ns"]),
        minimum=float(doc["min_ns"]),
        p50=float(doc["p50_ns"]),
        p90=float(doc["p90_ns"]),
        p95=float(doc["p95_ns"]),
        p99=float(doc["p99_ns"]),
        maximum=float(doc["max_ns"]),
        mean_ci=_bca_from_native_dict(cast(dict[str, Any], doc["mean_ci"]), default_engine=engine),
        p50_ci=_bca_from_native_dict(cast(dict[str, Any], doc["p50_ci"]), default_engine=engine),
        p90_ci=_bca_from_native_dict(cast(dict[str, Any], doc["p90_ci"]), default_engine=engine),
        p95_ci=_bca_from_native_dict(cast(dict[str, Any], doc["p95_ci"]), default_engine=engine),
        p99_ci=_bca_from_native_dict(cast(dict[str, Any], doc["p99_ci"]), default_engine=engine),
    )


def bca_confidence_interval(
    label: str,
    samples: Sequence[float],
    *,
    estimand: EstimandName = "mean",
    alpha: float = 0.05,
    resamples: int = DEFAULT_BOOTSTRAP_RESAMPLES,
    min_resamples: int = MIN_DEV_BOOTSTRAP_RESAMPLES,
    seed: int = 0xAE61_5BEE,
) -> BcaConfidenceInterval:
    """Compute a deterministic BCa confidence interval with Lemire sampling and block jackknife."""

    vals = _validate_numeric_samples(label, samples, min_len=2)
    if estimand not in _ESTIMAND_QUANTILES:
        raise ValueError(f"unsupported estimand: {estimand}")
    if not _is_finite_real(alpha) or not 0.0 < alpha < 0.5:
        raise ValueError("alpha must be in (0, 0.5)")
    if not _is_exact_int(resamples) or resamples < min_resamples:
        raise ValueError(f"resamples must be an exact integer >= {min_resamples}")

    native_fn = _native_bench_fn("aegis_bench_bca_ci_json")
    if native_fn is not None:
        raw_json = native_fn(
            label,
            list(vals),
            estimand,
            float(alpha),
            int(resamples),
            int(min_resamples),
            int(seed) & _U64_MASK,
        )
        doc = cast(dict[str, Any], json.loads(raw_json))
        return _bca_from_native_dict(doc, default_engine=STATS_ENGINE_RUST)

    n = len(vals)
    estimate = _eval_estimand(vals, estimand)
    first = vals[0]
    zero_var = all(v == first for v in vals)
    if zero_var:
        return _finalize_bca_interval(estimand, estimate, [estimate] * resamples, (), alpha, True)

    state = seed_from_label(label, n, seed) ^ seed_from_label(estimand, n, 17)
    q = _ESTIMAND_QUANTILES[estimand]
    boot: list[float] = []
    if q is None:
        n_float = float(n)
        for _ in range(resamples):
            total = 0.0
            for _i in range(n):
                state, idx = lemire_bounded_index(state, n)
                total += vals[idx]
            boot.append(total / n_float)
    else:
        sorted_fn = sorted
        for _ in range(resamples):
            draw: list[float] = []
            for _i in range(n):
                state, idx = lemire_bounded_index(state, n)
                draw.append(vals[idx])
            boot.append(quantile_type7_sorted(sorted_fn(draw), q))

    jack_vals = _jackknife_single_arm(vals, estimand)
    return _finalize_bca_interval(estimand, estimate, boot, jack_vals, alpha, False)


# ---------------------------------------------------------------------------
# Non-Parametric Tests, Binary Outcomes, Effect Sizes & Multiple Comparisons
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WilcoxonResult:
    n_total: int
    n_nonzero: int
    w_plus: float
    w_minus: float
    statistic: float
    p_value: float
    hodges_lehmann_pseudomedian: float
    exact: bool


@dataclass(frozen=True)
class MannWhitneyResult:
    n_a: int
    n_b: int
    u_a: float
    u_b: float
    u_statistic: float
    z_score: float
    p_value: float


@dataclass(frozen=True)
class WilsonScoreCi:
    successes: int
    total: int
    proportion: float
    ci_low: float
    ci_high: float
    alpha: float


@dataclass(frozen=True)
class McNemarResult:
    n01: int
    n10: int
    discordant_total: int
    p_value: float


@dataclass(frozen=True)
class NewcombeWilsonDiffCi:
    diff: float
    ci_low: float
    ci_high: float
    p_a: float
    p_b: float
    alpha: float


@dataclass(frozen=True)
class CliffsDeltaResult:
    delta: float
    abs_delta: float
    magnitude: str


@dataclass(frozen=True)
class SesoiPolicy:
    min_abs_cliffs_delta: float = 0.147
    min_relative_delta: float = 0.05
    binary_margin_pp: float = 0.02
    non_inferiority_margin_pp: float = -0.01

    def validate(self) -> None:
        for field_val in (self.min_abs_cliffs_delta, self.min_relative_delta, self.binary_margin_pp):
            if not _is_finite_real(field_val) or field_val < 0.0:
                raise ValueError("SESOI positive margins must be finite and non-negative")
        if not _is_finite_real(self.non_inferiority_margin_pp):
            raise ValueError("non_inferiority_margin_pp must be finite")


def hodges_lehmann_pseudomedian(diffs: Sequence[float]) -> float:
    """Compute exact Hodges-Lehmann pseudomedian ``median_{i <= j} (d_i + d_j)/2``."""

    vals = _validate_numeric_samples("hodges_lehmann", diffs, min_len=1)
    n = len(vals)
    if n == 1:
        return vals[0]
    s = sorted(vals)
    total_pairs = (n * (n + 1)) // 2
    if n <= 400:
        walsh = sorted(0.5 * (s[i] + s[j]) for i in range(n) for j in range(i, n))
        mid = total_pairs // 2
        if total_pairs % 2 == 1:
            return walsh[mid]
        return 0.5 * (walsh[mid - 1] + walsh[mid])

    def _select_kth(target_k: int) -> float:
        left = list(range(n))
        right = [n - 1] * n
        state = 0x517C_C1B7_2722_0A95 ^ n
        while True:
            active = sum(right[i] - left[i] + 1 for i in range(n) if left[i] <= right[i])
            if active == 0:
                return s[0]
            state, pick = lemire_bounded_index(state, active)
            acc = 0
            pivot = 0.0
            for i in range(n):
                if left[i] <= right[i]:
                    row_cnt = right[i] - left[i] + 1
                    if pick < acc + row_cnt:
                        pivot = s[i] + s[left[i] + (pick - acc)]
                        break
                    acc += row_cnt

            count_lt = 0
            count_le = 0
            j_lt = n - 1
            j_le = n - 1
            for i in range(n):
                while j_lt >= i and s[i] + s[j_lt] >= pivot:
                    j_lt -= 1
                if j_lt >= i:
                    count_lt += j_lt - i + 1
                while j_le >= i and s[i] + s[j_le] > pivot:
                    j_le -= 1
                if j_le >= i:
                    count_le += j_le - i + 1

            if target_k < count_lt:
                col = n - 1
                for i in range(n):
                    while col >= left[i] and s[i] + s[col] >= pivot:
                        col -= 1
                    if col < i:
                        left[i] = 1
                        right[i] = 0
                    else:
                        right[i] = col
            elif target_k >= count_le:
                col = 0
                for i in range(n):
                    if col < i:
                        col = i
                    while col < n and s[i] + s[col] <= pivot:
                        col += 1
                    if col > left[i]:
                        left[i] = col
            else:
                return 0.5 * pivot

    mid = total_pairs // 2
    if total_pairs % 2 == 1:
        return _select_kth(mid)
    return 0.5 * (_select_kth(mid - 1) + _select_kth(mid))


def wilcoxon_signed_rank_test(arm_a: Sequence[float], arm_b: Sequence[float]) -> WilcoxonResult:
    """Two-sided paired Wilcoxon signed-rank test on ``d_i = B_i - A_i`` + Hodges-Lehmann."""

    a = _validate_numeric_samples("wilcoxon_a", arm_a, min_len=1)
    b = _validate_numeric_samples("wilcoxon_b", arm_b, min_len=1)
    if len(a) != len(b):
        raise ValueError("paired Wilcoxon requires equal-length arms")
    diffs = tuple(vb - va for va, vb in zip(a, b, strict=True))
    hl = hodges_lehmann_pseudomedian(diffs)

    nonzero = sorted(((abs(d), d > 0.0) for d in diffs if d != 0.0), key=lambda pair: pair[0])
    m = len(nonzero)
    if m == 0:
        return WilcoxonResult(
            n_total=len(a),
            n_nonzero=0,
            w_plus=0.0,
            w_minus=0.0,
            statistic=0.0,
            p_value=1.0,
            hodges_lehmann_pseudomedian=hl,
            exact=True,
        )

    ranks = [0.0] * m
    tie_cube_sum = 0.0
    i = 0
    while i < m:
        j = i + 1
        while j < m and nonzero[j][0] == nonzero[i][0]:
            j += 1
        avg_rank = 0.5 * (i + 1 + j)
        for idx in range(i, j):
            ranks[idx] = avg_rank
        t = float(j - i)
        if t > 1.0:
            tie_cube_sum += t * t * t - t
        i = j

    w_plus = sum(rank for rank, (_, pos) in zip(ranks, nonzero, strict=True) if pos)
    total_rank_sum = 0.5 * m * (m + 1)
    w_minus = total_rank_sum - w_plus
    statistic = min(w_plus, w_minus)

    if m <= 25:
        total2 = m * (m + 1)
        twice_ranks = [round(r * 2.0) for r in ranks]
        w_plus2 = sum(r2 for r2, (_, pos) in zip(twice_ranks, nonzero, strict=True) if pos)
        ways = [0] * (total2 + 1)
        ways[0] = 1
        for r2 in twice_ranks:
            for s_idx in range(total2, r2 - 1, -1):
                ways[s_idx] += ways[s_idx - r2]
        min_s = min(w_plus2, total2 - w_plus2)
        tail = sum(ways[: min_s + 1])
        p_val = min(1.0, (2.0 * tail) / float(1 << m))
        exact = True
    else:
        mean_w = 0.25 * m * (m + 1)
        var_w = (m * (m + 1) * (2 * m + 1)) / 24.0 - tie_cube_sum / 48.0
        if var_w <= 1e-30:
            p_val = 1.0
        else:
            z = max(0.0, abs(w_plus - mean_w) - 0.5) / math.sqrt(var_w)
            p_val = min(1.0, max(0.0, 2.0 * (1.0 - normal_cdf(z))))
        exact = False

    return WilcoxonResult(
        n_total=len(a),
        n_nonzero=m,
        w_plus=w_plus,
        w_minus=w_minus,
        statistic=statistic,
        p_value=p_val,
        hodges_lehmann_pseudomedian=hl,
        exact=exact,
    )


def mann_whitney_u_test(arm_a: Sequence[float], arm_b: Sequence[float]) -> MannWhitneyResult:
    """Two-sided unpaired Mann-Whitney U test with tie correction."""

    a = _validate_numeric_samples("mann_whitney_a", arm_a, min_len=1)
    b = _validate_numeric_samples("mann_whitney_b", arm_b, min_len=1)
    n_a = len(a)
    n_b = len(b)
    total_n = n_a + n_b
    tagged = sorted(((v, False) for v in a), key=lambda pair: pair[0])
    tagged.extend((v, True) for v in b)
    tagged.sort(key=lambda pair: pair[0])

    rank_sum_b = 0.0
    tie_cube_sum = 0.0
    i = 0
    while i < total_n:
        j = i + 1
        while j < total_n and tagged[j][0] == tagged[i][0]:
            j += 1
        avg_rank = 0.5 * (i + 1 + j)
        b_cnt = sum(1 for _, is_b in tagged[i:j] if is_b)
        rank_sum_b += b_cnt * avg_rank
        t = float(j - i)
        if t > 1.0:
            tie_cube_sum += t * t * t - t
        i = j

    u_b = rank_sum_b - 0.5 * n_b * (n_b + 1)
    u_a = n_a * n_b - u_b
    u_stat = min(u_a, u_b)
    mu = 0.5 * n_a * n_b
    tie_term = tie_cube_sum / (total_n * (total_n - 1)) if total_n > 1 else 0.0
    sigma_sq = (n_a * n_b / 12.0) * ((total_n + 1.0) - tie_term)
    if sigma_sq <= 1e-30:
        z_score = 0.0
        p_value = 1.0
    else:
        sigma = math.sqrt(sigma_sq)
        z_score = (u_b - mu) / sigma
        z_abs = max(0.0, abs(u_b - mu) - 0.5) / sigma
        p_value = min(1.0, max(0.0, 2.0 * (1.0 - normal_cdf(z_abs))))

    return MannWhitneyResult(
        n_a=n_a,
        n_b=n_b,
        u_a=u_a,
        u_b=u_b,
        u_statistic=u_stat,
        z_score=z_score,
        p_value=p_value,
    )


def wilson_score_ci(successes: int, total: int, *, alpha: float = 0.05) -> WilsonScoreCi:
    """Compute Wilson score binomial confidence interval."""

    if not _is_exact_int(successes) or not _is_exact_int(total) or total <= 0 or not 0 <= successes <= total:
        raise ValueError("total must be positive integer and 0 <= successes <= total")
    if not _is_finite_real(alpha) or not 0.0 < alpha < 0.5:
        raise ValueError("alpha must be in (0, 0.5)")
    p_hat = successes / total
    z = normal_inv_cdf(1.0 - 0.5 * alpha)
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p_hat + z2 / (2.0 * total)) / denom
    half = (z * math.sqrt((p_hat * (1.0 - p_hat)) / total + z2 / (4.0 * total * total))) / denom
    return WilsonScoreCi(
        successes=successes,
        total=total,
        proportion=p_hat,
        ci_low=max(0.0, min(1.0, center - half)),
        ci_high=max(0.0, min(1.0, center + half)),
        alpha=alpha,
    )


def exact_mcnemar_test(n01: int, n10: int) -> McNemarResult:
    """Exact two-sided McNemar binomial test over discordant pairs ``(n01, n10)``."""

    if not _is_exact_int(n01) or not _is_exact_int(n10) or n01 < 0 or n10 < 0:
        raise ValueError("n01 and n10 must be non-negative integers")
    m = n01 + n10
    if m == 0:
        return McNemarResult(n01=0, n10=0, discordant_total=0, p_value=1.0)
    k_max = min(n01, n10)
    log_n_fact = math.lgamma(m + 1)
    log_half_pow = -m * math.log(2.0)
    one_sided = math.fsum(
        math.exp(log_n_fact - math.lgamma(k + 1) - math.lgamma(m - k + 1) + log_half_pow) for k in range(k_max + 1)
    )
    return McNemarResult(n01=n01, n10=n10, discordant_total=m, p_value=min(1.0, 2.0 * one_sided))


def newcombe_wilson_diff_ci(
    n11: int,
    n10: int,
    n01: int,
    n00: int,
    *,
    alpha: float = 0.05,
) -> NewcombeWilsonDiffCi:
    """Newcombe (1998) Method 10 paired difference CI for ``p_B - p_A``."""

    for count in (n11, n10, n01, n00):
        if not _is_exact_int(count) or count < 0:
            raise ValueError("contingency table counts must be non-negative integers")
    n = n11 + n10 + n01 + n00
    if n == 0:
        raise ValueError("contingency table cannot be empty")
    w1 = wilson_score_ci(n11 + n10, n, alpha=alpha)
    w2 = wilson_score_ci(n11 + n01, n, alpha=alpha)
    p_a = w1.proportion
    p_b = w2.proportion
    diff = p_b - p_a

    e = float(n11 + n10)
    f = float(n01 + n00)
    g = float(n11 + n01)
    h = float(n10 + n00)
    denom = math.sqrt(e * f * g * h)
    if denom <= 0.0:
        phi = 0.0
    else:
        psi = float(n11 * n00 - n10 * n01)
        if psi > 0.0:
            half_n = 0.5 * n
            phi = (psi - half_n) / denom if psi > half_n else 0.0
        else:
            phi = psi / denom

    d_lo_sq = (p_b - w2.ci_low) ** 2 - 2.0 * phi * (p_b - w2.ci_low) * (w1.ci_high - p_a) + (w1.ci_high - p_a) ** 2
    d_hi_sq = (w2.ci_high - p_b) ** 2 - 2.0 * phi * (w2.ci_high - p_b) * (p_a - w1.ci_low) + (p_a - w1.ci_low) ** 2
    return NewcombeWilsonDiffCi(
        diff=diff,
        ci_low=max(-1.0, min(1.0, diff - math.sqrt(max(0.0, d_lo_sq)))),
        ci_high=max(-1.0, min(1.0, diff + math.sqrt(max(0.0, d_hi_sq)))),
        p_a=p_a,
        p_b=p_b,
        alpha=alpha,
    )


def unbiased_pass_at_k(n: int, c: int, k: int) -> float:
    """Compute unbiased estimator ``pass@k = 1 - C(n-c, k)/C(n, k)``."""

    if not (_is_exact_int(n) and _is_exact_int(c) and _is_exact_int(k)) or n <= 0 or k <= 0 or k > n or not 0 <= c <= n:
        raise ValueError("invalid pass@k arguments")
    if n - c < k:
        return 1.0
    prod = 1.0
    for i in range(k):
        prod *= (n - c - i) / (n - i)
    return max(0.0, min(1.0, 1.0 - prod))


def pass_at_k_with_bca_ci(
    tasks: Sequence[tuple[int, int]],
    *,
    k: int,
    alpha: float = 0.05,
    resamples: int = DEFAULT_BOOTSTRAP_RESAMPLES,
    min_resamples: int = MIN_DEV_BOOTSTRAP_RESAMPLES,
    seed: int = 0xAE61_5BEE,
) -> BcaConfidenceInterval:
    """Compute mean ``pass@k`` across tasks with BCa confidence interval."""

    if len(tasks) < 2:
        raise ValueError("pass@k BCa CI requires at least 2 task instances")
    scores = [unbiased_pass_at_k(n, c, k) for n, c in tasks]
    return bca_confidence_interval(
        f"pass@{k}",
        scores,
        estimand="mean",
        alpha=alpha,
        resamples=resamples,
        min_resamples=min_resamples,
        seed=seed,
    )


def cliffs_delta(arm_a: Sequence[float], arm_b: Sequence[float]) -> CliffsDeltaResult:
    """Compute Cliff's delta ``(1 / (n_a * n_b)) * sum sign(b_j - a_i)`` with Romano magnitude."""

    a = sorted(_validate_numeric_samples("cliffs_delta_a", arm_a, min_len=1))
    b = _validate_numeric_samples("cliffs_delta_b", arm_b, min_len=1)
    n_a = len(a)
    n_b = len(b)
    net = 0
    for vb in b:
        lt = bisect_left(a, vb)
        le = bisect_right(a, vb)
        gt = n_a - le
        net += lt - gt
    delta = net / float(n_a * n_b)
    abs_d = abs(delta)
    if abs_d < 0.147:
        mag = "negligible"
    elif abs_d < 0.33:
        mag = "small"
    elif abs_d < 0.474:
        mag = "medium"
    else:
        mag = "large"
    return CliffsDeltaResult(delta=delta, abs_delta=abs_d, magnitude=mag)


def holm_bonferroni_with_provenance(p_values: Sequence[float]) -> tuple[tuple[float, ...], str]:
    """Holm-Bonferroni step-down adjusted p-values paired with explicit `stats_engine` provenance."""

    if not p_values:
        native_fn = _native_bench_fn("aegis_bench_holm_bonferroni_json")
        return (), (STATS_ENGINE_RUST if native_fn is not None else STATS_ENGINE_PYTHON)
    for p in p_values:
        if not _is_finite_real(p) or not 0.0 <= p <= 1.0:
            raise ValueError("p-values must be finite and in [0, 1]")
    native_fn = _native_bench_fn("aegis_bench_holm_bonferroni_json")
    if native_fn is not None:
        raw_json = native_fn([float(p) for p in p_values])
        parsed = json.loads(raw_json)
        if isinstance(parsed, dict):
            parsed_dict = cast(dict[str, Any], parsed)
            raw_adj = parsed_dict.get("adjusted_p_values")
            if isinstance(raw_adj, list):
                engine = str(parsed_dict.get("stats_engine") or STATS_ENGINE_RUST)
                return tuple(float(x) for x in cast(list[Any], raw_adj)), engine
        elif isinstance(parsed, list):
            return tuple(float(x) for x in cast(list[Any], parsed)), STATS_ENGINE_RUST
    m = len(p_values)
    indexed = sorted(enumerate(float(p) for p in p_values), key=lambda pair: pair[1])
    adjusted = [1.0] * m
    running_max = 0.0
    for rank, (orig_idx, raw_p) in enumerate(indexed):
        candidate = min(1.0, raw_p * float(m - rank))
        if candidate > running_max:
            running_max = candidate
        adjusted[orig_idx] = running_max
    return tuple(adjusted), STATS_ENGINE_PYTHON


def holm_bonferroni(p_values: Sequence[float]) -> tuple[float, ...]:
    """Holm-Bonferroni step-down adjusted p-values preserving original index order."""

    adjusted, _engine = holm_bonferroni_with_provenance(p_values)
    return adjusted


# ---------------------------------------------------------------------------
# Environment Fingerprint V3 & Contamination Gate
# ---------------------------------------------------------------------------


def _detect_ram_bytes() -> int:
    if sys.platform == "win32":
        win_fields: list[tuple[str, Any]] = [
            ("dwLength", ctypes.c_uint32),
            ("dwMemoryLoad", ctypes.c_uint32),
            ("ullTotalPhys", ctypes.c_uint64),
            ("ullAvailPhys", ctypes.c_uint64),
            ("ullTotalPageFile", ctypes.c_uint64),
            ("ullAvailPageFile", ctypes.c_uint64),
            ("ullTotalVirtual", ctypes.c_uint64),
            ("ullAvailVirtual", ctypes.c_uint64),
            ("ullAvailExtendedVirtual", ctypes.c_uint64),
        ]
        memory_status_cls: Any = type("_MemoryStatusEx", (ctypes.Structure,), {"_fields_": win_fields})
        stat = memory_status_cls()
        stat.dwLength = ctypes.sizeof(memory_status_cls)
        try:
            kernel32: Any = getattr(ctypes, "windll", None)
            if kernel32 is not None and kernel32.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                return int(stat.ullTotalPhys)
        except OSError, AttributeError:
            return 0
    try:
        sysconf_fn: Any = getattr(os, "sysconf", None)
        if callable(sysconf_fn):
            raw_pages = sysconf_fn("SC_PHYS_PAGES")
            raw_page_size = sysconf_fn("SC_PAGE_SIZE")
            if isinstance(raw_pages, int) and isinstance(raw_page_size, int) and raw_pages > 0 and raw_page_size > 0:
                return raw_pages * raw_page_size
    except OSError, ValueError, TypeError:
        return 0
    return 0


def _best_effort_git_state(workspace_root: Path | None = None) -> tuple[str, bool]:
    try:
        sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=workspace_root,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2.0,
        ).strip()
        porcelain = subprocess.check_output(
            ["git", "status", "--porcelain"],
            cwd=workspace_root,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2.0,
        ).strip()
        return (sha or "unknown", porcelain == "")
    except OSError, subprocess.SubprocessError:
        return "unknown", False


def _best_effort_load_avg() -> float | None:
    try:
        getloadavg_fn: Any = getattr(os, "getloadavg", None)
        if callable(getloadavg_fn):
            load_vals = cast(tuple[float, float, float], getloadavg_fn())
            return float(load_vals[0])
    except OSError, TypeError, ValueError:
        return None
    return None


def _hardware_frequency_khz() -> tuple[tuple[str, int], ...]:
    if sys.platform != "linux":
        return ()
    try:
        policies = sorted(Path("/sys/devices/system/cpu/cpufreq").glob("policy[0-9]*"))
        readings_list: list[tuple[str, int]] = []
        for policy in policies:
            freq_khz: int | None = None
            for candidate in (policy / "cpuinfo_cur_freq", policy / "scaling_cur_freq"):
                try:
                    raw = candidate.read_text(encoding="ascii").strip()
                    val = int(raw)
                except OSError, ValueError:
                    continue
                if val > 0:
                    freq_khz = val
                    break
            if freq_khz is not None:
                readings_list.append((policy.name, freq_khz))
        readings = tuple(readings_list)
    except OSError, ValueError:
        return ()
    return readings if readings and all(frequency > 0 for _, frequency in readings) else ()


def _parse_darwin_pmset_therm(output: str) -> str | None:
    lowered = output.casefold()
    for line in lowered.splitlines():
        if "cpu_speed_limit" in line:
            tail = line.split("cpu_speed_limit", 1)[1]
            digits = "".join(ch if ch.isdigit() else " " for ch in tail).split()
            if digits:
                speed = int(digits[0])
                if speed >= 100:
                    return "nominal"
                if speed >= 80:
                    return "fair"
                if speed >= 50:
                    return "serious"
                return "critical"
    if "no thermal warning" in lowered:
        return "nominal"
    if "thermal" in lowered and "warning" in lowered:
        return "serious"
    return None


def _darwin_thermal_state() -> str | None:
    if sys.platform != "darwin":
        return None
    try:
        proc = subprocess.run(
            ["pmset", "-g", "therm"],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            parsed = _parse_darwin_pmset_therm(proc.stdout)
            if parsed is not None:
                return parsed
    except OSError, subprocess.SubprocessError:
        pass
    try:
        proc = subprocess.run(
            ["sysctl", "-n", "machdep.xcpm.cpu_thermal_level"],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip().isdigit():
            level = int(proc.stdout.strip())
            if level == 0:
                return "nominal"
            if level <= 30:
                return "fair"
            if level <= 70:
                return "serious"
            return "critical"
    except OSError, subprocess.SubprocessError, ValueError:
        pass
    return None


def _darwin_cpu_topology() -> tuple[str | None, int | None, int | None]:
    if sys.platform != "darwin":
        return None, None, None
    brand: str | None = None
    physical: int | None = None
    ram_bytes: int | None = None
    try:
        out = subprocess.run(
            ["sysctl", "-n", "machdep.cpu.brand_string", "hw.physicalcpu", "hw.memsize"],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
        if out.returncode == 0:
            lines = [line.strip() for line in out.stdout.splitlines() if line.strip()]
            if len(lines) >= 1:
                brand = lines[0]
            if len(lines) >= 2 and lines[1].isdigit():
                physical = int(lines[1])
            if len(lines) >= 3 and lines[2].isdigit():
                ram_bytes = int(lines[2])
    except OSError, subprocess.SubprocessError, ValueError:
        pass
    return brand, physical, ram_bytes


def _parse_proc_stat_steal(proc_stat_text: str) -> tuple[int, int] | None:
    for line in proc_stat_text.splitlines():
        if line.startswith("cpu "):
            parts = line.split()[1:]
            if len(parts) < 8:
                return None
            try:
                values = [int(tok) for tok in parts]
            except ValueError:
                return None
            return values[7], sum(values)
    return None


def _linux_cpu_steal_sample() -> tuple[int, int] | None:
    if sys.platform != "linux":
        return None
    try:
        return _parse_proc_stat_steal(Path("/proc/stat").read_text(encoding="ascii"))
    except OSError:
        return None


def _detect_virtualization() -> str | None:
    if sys.platform != "linux":
        return None
    try:
        product = Path("/sys/class/dmi/id/product_name").read_text(encoding="ascii", errors="ignore").strip().casefold()
        if "google compute engine" in product:
            return "gce"
        if "kvm" in product or "qemu" in product:
            return "kvm"
    except OSError:
        pass
    try:
        cpuinfo = Path("/proc/cpuinfo").read_text(encoding="ascii", errors="ignore")
        if "hypervisor" in cpuinfo:
            return "hypervisor"
    except OSError:
        pass
    return None


def _worst_thermal_state(before: str | None, after: str | None) -> str | None:
    ranks = {"nominal": 0, "fair": 1, "serious": 2, "critical": 3}
    if before is None:
        return after.casefold() if after is not None else None
    if after is None:
        return before.casefold()
    b_norm, a_norm = before.casefold(), after.casefold()
    if b_norm in ranks and a_norm in ranks:
        return a_norm if ranks[a_norm] >= ranks[b_norm] else b_norm
    return a_norm


def _compute_steal_ratio(before: tuple[int, int] | None, after: tuple[int, int] | None) -> float | None:
    if before is None or after is None:
        return None
    dt = after[1] - before[1]
    if dt < 0:
        return None
    if dt == 0:
        return 0.0
    ds = max(0, min(dt, after[0] - before[0]))
    return ds / dt


@dataclass(frozen=True)
class BenchmarkHostSample:
    load_avg: float | None
    hardware_frequency_khz: tuple[tuple[str, int], ...]
    probe_duration_ns: int
    thermal_state: str | None = None
    cpu_steal_jiffies: tuple[int, int] | None = None
    virtualization: str | None = None

    @classmethod
    def capture(cls) -> BenchmarkHostSample:
        start_ns = time.perf_counter_ns()
        load_avg = _best_effort_load_avg()
        frequency_khz = _hardware_frequency_khz()
        thermal_state = _darwin_thermal_state()
        steal_jiffies = _linux_cpu_steal_sample()
        virtualization = _detect_virtualization()
        return cls(
            load_avg,
            frequency_khz,
            time.perf_counter_ns() - start_ns,
            thermal_state=thermal_state,
            cpu_steal_jiffies=steal_jiffies,
            virtualization=virtualization,
        )


@dataclass(frozen=True)
class EnvironmentFingerprintV3:
    git_sha: str
    worktree_clean: bool
    cpu_model: str
    cpu_governor: str
    pinned_cores: str
    logical_cpus: int
    physical_cpus: int | None
    ram_bytes: int
    os_kernel: str
    rustc_version: str
    python_version: str
    allocator: str
    locale_name: str
    network_policy: str
    pre_run_load_avg: float | None = None
    post_run_load_avg: float | None = None
    baseline_cpu_mhz: float | None = None
    measured_cpu_mhz: float | None = None
    fs_leak_detected: bool = False
    sandbox_leak_detected: bool = False
    host_samples: tuple[BenchmarkHostSample, ...] = ()
    thermal_state: str | None = None
    cpu_steal_ratio: float | None = None
    virtualization: str | None = None

    @classmethod
    def capture(
        cls,
        *,
        network_policy: str,
        rustc_version: str = "unknown",
        cpu_governor: str = "unknown",
        pinned_cores: str = "unpinned",
        allocator: str = "pymalloc+system",
        baseline_cpu_mhz: float | None = None,
        measured_cpu_mhz: float | None = None,
        pre_run_load_avg: float | None = None,
        post_run_load_avg: float | None = None,
        fs_leak_detected: bool = False,
        sandbox_leak_detected: bool = False,
        workspace_root: Path | None = None,
        thermal_state: str | None = None,
        cpu_steal_ratio: float | None = None,
        virtualization: str | None = None,
    ) -> EnvironmentFingerprintV3:
        git_sha, worktree_clean = _best_effort_git_state(workspace_root)
        darwin_brand, darwin_physical, darwin_ram = _darwin_cpu_topology()
        resolved_model = darwin_brand or platform.processor() or platform.machine() or "unknown"
        resolved_ram = darwin_ram if darwin_ram is not None and darwin_ram > 0 else _detect_ram_bytes()
        resolved_governor = "apple-pmu" if (cpu_governor == "unknown" and sys.platform == "darwin") else cpu_governor
        resolved_virt = virtualization if virtualization is not None else _detect_virtualization()
        return cls(
            git_sha=git_sha,
            worktree_clean=worktree_clean,
            cpu_model=resolved_model,
            cpu_governor=resolved_governor,
            pinned_cores=pinned_cores,
            logical_cpus=os.cpu_count() or 0,
            physical_cpus=darwin_physical,
            ram_bytes=resolved_ram,
            os_kernel=f"{platform.system() or 'unknown'}-{platform.release() or 'unknown'}",
            rustc_version=rustc_version,
            python_version=platform.python_version(),
            allocator=allocator,
            locale_name=locale.getpreferredencoding(False) or "unknown",
            network_policy=network_policy,
            pre_run_load_avg=pre_run_load_avg,
            post_run_load_avg=post_run_load_avg,
            baseline_cpu_mhz=baseline_cpu_mhz,
            measured_cpu_mhz=measured_cpu_mhz,
            fs_leak_detected=fs_leak_detected,
            sandbox_leak_detected=sandbox_leak_detected,
            thermal_state=thermal_state,
            cpu_steal_ratio=cpu_steal_ratio,
            virtualization=resolved_virt,
        )

    @classmethod
    def capture_host(
        cls,
        before: BenchmarkHostSample,
        *,
        network_policy: str,
        workspace_root: Path | None = None,
        after: BenchmarkHostSample | None = None,
    ) -> EnvironmentFingerprintV3:
        """Close a measurement interval and retain the observations from both ends."""
        if after is None:
            after = BenchmarkHostSample.capture()
        prior_frequency = dict(before.hardware_frequency_khz)
        final_frequency = dict(after.hardware_frequency_khz)
        comparable = bool(prior_frequency) and prior_frequency.keys() == final_frequency.keys()
        environment = cls.capture(
            network_policy=network_policy,
            pre_run_load_avg=before.load_avg,
            post_run_load_avg=after.load_avg,
            baseline_cpu_mhz=statistics.median(prior_frequency.values()) / 1_000 if comparable else None,
            measured_cpu_mhz=statistics.median(final_frequency.values()) / 1_000 if comparable else None,
            workspace_root=workspace_root,
            thermal_state=_worst_thermal_state(before.thermal_state, after.thermal_state),
            cpu_steal_ratio=_compute_steal_ratio(before.cpu_steal_jiffies, after.cpu_steal_jiffies),
            virtualization=after.virtualization or before.virtualization,
        )
        return replace(environment, host_samples=(before, after))

    def evaluate_contamination(
        self,
        *,
        enforce_clean_worktree: bool = False,
        required_checks: Sequence[str] = ("load_avg", "thermal"),
    ) -> tuple[str, tuple[str, ...]]:
        reasons: list[str] = []
        unavailable: list[str] = []
        if not _is_exact_int(self.logical_cpus) or self.logical_cpus < 1:
            reasons.append("logical_cpus_invalid")
        if self.physical_cpus is not None and (not _is_exact_int(self.physical_cpus) or self.physical_cpus < 1):
            reasons.append("physical_cpus_invalid")
        if not _is_exact_int(self.ram_bytes) or self.ram_bytes < 0:
            reasons.append("ram_bytes_invalid")
        if type(self.worktree_clean) is not bool:
            reasons.append("worktree_clean_invalid")
        if type(self.fs_leak_detected) is not bool or type(self.sandbox_leak_detected) is not bool:
            reasons.append("leak_flags_invalid")

        load_limit = 0.25 * max(1, self.logical_cpus if _is_exact_int(self.logical_cpus) else 1)
        for label, load in (("pre", self.pre_run_load_avg), ("post", self.post_run_load_avg)):
            if load is None:
                if "load_avg" in required_checks:
                    unavailable.append("load_avg_unavailable")
            elif not _is_finite_real(load) or load < 0:
                reasons.append(f"{label}_run_load_avg_invalid")
            elif load > load_limit:
                reasons.append(f"{label}_run_load_avg_exceeded")

        thermal_satisfied = False
        baseline, measured = self.baseline_cpu_mhz, self.measured_cpu_mhz
        if any(value is not None and (not _is_finite_real(value) or value < 0.0) for value in (baseline, measured)):
            reasons.append("cpu_mhz_invalid")
        elif baseline not in (None, 0.0) and measured not in (None, 0.0):
            assert baseline is not None and measured is not None
            thermal_satisfied = True
            if (baseline - measured) / baseline > 0.10:
                reasons.append("cpu_frequency_drop_gt_10pct")

        if self.thermal_state is not None:
            if type(self.thermal_state) is not str:
                reasons.append("thermal_state_invalid")
            else:
                norm_thermal = self.thermal_state.strip().casefold()
                if norm_thermal == "nominal":
                    thermal_satisfied = True
                elif norm_thermal in {"fair", "serious", "critical"}:
                    thermal_satisfied = True
                    reasons.append(f"thermal_pressure_elevated:{norm_thermal}")
                else:
                    reasons.append("thermal_state_invalid")

        if self.cpu_steal_ratio is not None:
            if not _is_finite_real(self.cpu_steal_ratio) or not 0.0 <= self.cpu_steal_ratio <= 1.0:
                reasons.append("cpu_steal_ratio_invalid")
            else:
                if self.cpu_steal_ratio > 0.01:
                    reasons.append("kvm_cpu_steal_gt_1pct")
                if isinstance(self.virtualization, str) and self.virtualization.strip().casefold() in {
                    "kvm",
                    "gce",
                    "qemu",
                    "hypervisor",
                }:
                    thermal_satisfied = True

        if "thermal" in required_checks and not thermal_satisfied and "cpu_mhz_invalid" not in reasons:
            unavailable.append("cpu_frequency_unavailable")

        if self.fs_leak_detected is True:
            reasons.append("fs_leak_detected")
        if self.sandbox_leak_detected is True:
            reasons.append("sandbox_leak_detected")
        if enforce_clean_worktree and self.worktree_clean is False:
            reasons.append("dirty_worktree_in_strict_run")

        for key, raw in (
            ("git_sha", self.git_sha),
            ("cpu_model", self.cpu_model),
            ("cpu_governor", self.cpu_governor),
            ("pinned_cores", self.pinned_cores),
            ("os_kernel", self.os_kernel),
            ("rustc_version", self.rustc_version),
            ("python_version", self.python_version),
            ("allocator", self.allocator),
            ("locale_name", self.locale_name),
            ("network_policy", self.network_policy),
        ):
            if type(raw) is not str or not raw.strip():
                reasons.append(f"missing_{key}")

        verdict = "CONTAMINATED" if reasons else ("UNKNOWN" if unavailable else "CLEAN")
        return verdict, tuple(dict.fromkeys(reasons + unavailable))

    @property
    def environment_hash(self) -> str:
        verdict, reasons = self.evaluate_contamination()
        if verdict == "CONTAMINATED" and any(r.startswith("missing_") or r.endswith("_invalid") for r in reasons):
            raise ValueError(f"incomplete benchmark environment fingerprint v3: {','.join(reasons)}")
        return _digest({"schema": "aegis-environment-fingerprint-v3", **asdict(self)})


# ---------------------------------------------------------------------------
# Protocol V3 & Paired AB/BA Evaluation
# ---------------------------------------------------------------------------


_RECOGNIZED_V3_CONTAMINATION_CHECKS: frozenset[str] = frozenset(
    {"load_avg", "thermal", "leak", "worktree_clean", "cpu_steal"}
)
_HOST_TELEMETRY_V3_CHECKS: frozenset[str] = frozenset({"load_avg", "thermal", "cpu_steal"})


@dataclass(frozen=True)
class BenchmarkProtocolV3:
    name: str
    metric: str
    direction: str = "higher_is_better"
    alpha: float = 0.05
    min_trials: int = 30
    warmups: int = 10
    paired_blocks: int = 30
    bootstrap_resamples: int = DEFAULT_BOOTSTRAP_RESAMPLES
    ci_enforced: bool = True
    preregistered_seeds: tuple[int, ...] = ()
    frozen_split_hash: str = ""
    contamination_checks: tuple[str, ...] = ()
    percentile: int | None = None
    sesoi: SesoiPolicy = field(default_factory=SesoiPolicy)

    def validate(self) -> None:
        if (
            type(self.name) is not str
            or type(self.metric) is not str
            or type(self.direction) is not str
            or type(self.frozen_split_hash) is not str
            or not self.name.strip()
            or not self.metric.strip()
            or not self.frozen_split_hash.strip()
        ):
            raise ValueError("benchmark name, metric and frozen_split_hash are required")
        if self.direction not in {"higher_is_better", "lower_is_better"}:
            raise ValueError("benchmark direction must be higher_is_better or lower_is_better")
        if not _is_finite_real(self.alpha) or not 0.0 < self.alpha < 0.5:
            raise ValueError("alpha must be in (0, 0.5)")
        if (
            not _is_exact_int(self.min_trials)
            or not _is_exact_int(self.warmups)
            or not _is_exact_int(self.paired_blocks)
            or self.min_trials < 30
            or self.warmups < 10
            or self.paired_blocks < 30
        ):
            raise ValueError("V3 protocol requires >=30 trials, >=10 warmups, >=30 paired blocks")
        min_boot = DEFAULT_BOOTSTRAP_RESAMPLES if self.ci_enforced else MIN_DEV_BOOTSTRAP_RESAMPLES
        if not _is_exact_int(self.bootstrap_resamples) or self.bootstrap_resamples < min_boot:
            raise ValueError(f"bootstrap_resamples must be an exact int >= {min_boot}")
        if type(self.preregistered_seeds) not in (list, tuple) or len(self.preregistered_seeds) < 5:
            raise ValueError("V3 protocol requires at least 5 unique preregistered integer seeds")
        if any(not _is_exact_int(seed) for seed in self.preregistered_seeds):
            raise ValueError("preregistered_seeds must contain exact integers")
        if len(set(self.preregistered_seeds)) != len(self.preregistered_seeds):
            raise ValueError("preregistered_seeds must be unique")
        if (
            type(self.contamination_checks) not in (list, tuple)
            or not self.contamination_checks
            or any(type(item) is not str or not item.strip() for item in self.contamination_checks)
        ):
            raise ValueError("contamination_checks must be non-empty strings")
        normalized_checks = {item.strip().casefold() for item in self.contamination_checks}
        unknown_checks = normalized_checks - _RECOGNIZED_V3_CONTAMINATION_CHECKS
        if unknown_checks:
            raise ValueError(f"unrecognized V3 contamination_checks: {', '.join(sorted(unknown_checks))}")
        if not (normalized_checks & _HOST_TELEMETRY_V3_CHECKS):
            raise ValueError(
                "V3 contamination_checks must include at least one host telemetry check (load_avg, thermal, or cpu_steal)"
            )
        if self.percentile is not None and (
            not _is_exact_int(self.percentile) or self.percentile not in {50, 90, 95, 99}
        ):
            raise ValueError("percentile must be None or one of {50, 90, 95, 99}")
        if self.percentile == 95 and self.min_trials < 100:
            raise ValueError("p95 requires at least 100 observations")
        if self.percentile == 99 and self.min_trials < 1000:
            raise ValueError("p99 requires at least 1000 observations")
        if type(self.sesoi) is not SesoiPolicy:
            raise ValueError("sesoi must be SesoiPolicy")
        self.sesoi.validate()

    @property
    def protocol_hash(self) -> str:
        self.validate()
        return _digest({"schema": "aegis-bench-protocol-v3", **asdict(self)})


EffectDirection = Literal["IMPROVEMENT", "REGRESSION", "NO_SIGNIFICANT_CHANGE"]
OpenLoopMode = Literal["OPEN_LOOP_QUEUE_SIMULATION", "LIVE_CONCURRENT_OPEN_LOOP"]


def matched_rank_biserial(wilcoxon: WilcoxonResult) -> float:
    """Matched-pairs rank-biserial correlation r_b = (W+ - W-) / (W+ + W-) in [-1, 1]."""

    denom = wilcoxon.w_plus + wilcoxon.w_minus
    if denom <= 0.0 or not math.isfinite(denom):
        return 0.0
    return max(-1.0, min(1.0, (wilcoxon.w_plus - wilcoxon.w_minus) / denom))


def _canonical_output_bytes(output: object) -> bytes:
    if isinstance(output, bytes):
        return output
    if isinstance(output, bytearray):
        return bytes(output)
    if isinstance(output, memoryview):
        return output.tobytes()
    if isinstance(output, str):
        return output.encode("utf-8", errors="surrogatepass")
    return json.dumps(output, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


class InLoopOutputAccumulator:
    """Folds every timed benchmark iteration's SUT output into a running digest."""

    def __init__(self) -> None:
        self._running_digest: str = blake2b(b"aegis-bench-in-loop-accumulator-v3-genesis", digest_size=32).hexdigest()
        self._iteration_count: int = 0
        self._distinct_digests: set[str] = set()
        self._sample_outputs: list[tuple[str, str]] = []

    def fold_iteration(self, iteration: int, payload_tag: str, output: object) -> str:
        raw = _canonical_output_bytes(output)
        iter_digest = blake2b(raw, digest_size=32).hexdigest()
        self._distinct_digests.add(iter_digest)
        chain_bytes = f"{self._running_digest}|{iteration}|{payload_tag}|{iter_digest}".encode()
        self._running_digest = blake2b(chain_bytes, digest_size=32).hexdigest()
        self._iteration_count += 1
        if len(self._sample_outputs) < 16:
            self._sample_outputs.append((payload_tag, iter_digest))
        return iter_digest

    @property
    def digest(self) -> str:
        return self._running_digest

    @property
    def iteration_count(self) -> int:
        return self._iteration_count

    @property
    def distinct_digest_count(self) -> int:
        return len(self._distinct_digests)

    @property
    def distinct_digests(self) -> tuple[str, ...]:
        return tuple(sorted(self._distinct_digests))


def compute_sut_provenance_hash(
    sut_paths: Sequence[str | Path],
    *,
    workspace_root: Path | str | None = None,
    extra_fingerprint: str = "",
) -> str:
    """Compute a deterministic provenance hash over the real SUT source/binary bytes."""

    root = Path(workspace_root).expanduser().resolve() if workspace_root is not None else None
    if not sut_paths and not extra_fingerprint.strip():
        raise ValueError("sut_paths or extra_fingerprint is required to compute SUT provenance hash")
    records: list[tuple[str, str, int]] = []
    for raw_path in sut_paths:
        p = Path(raw_path)
        resolved = (root / p).resolve() if (root is not None and not p.is_absolute()) else p.expanduser().resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f"SUT provenance path does not exist: {resolved}")
        raw_bytes = resolved.read_bytes()
        rel_label = (
            resolved.relative_to(root).as_posix()
            if root is not None and resolved.is_relative_to(root)
            else resolved.name
        )
        records.append((rel_label, blake2b(raw_bytes, digest_size=32).hexdigest(), len(raw_bytes)))
    records.sort()
    git_sha, worktree_clean = _best_effort_git_state(root)
    return _digest(
        {
            "schema": "aegis-sut-provenance-v3",
            "git_sha": git_sha,
            "worktree_clean": worktree_clean,
            "files": records,
            "extra_fingerprint": extra_fingerprint,
        }
    )


@dataclass(frozen=True)
class BenchmarkExecutionAttestation:
    """Harness-generated proof binding real warmups, blocks, in-loop digest, validator, SUT, and canary."""

    recorded_warmups: int
    recorded_paired_blocks: int
    output_digest: str
    per_iteration_digest_count: int
    distinct_output_digests: int
    validator_command: tuple[str, ...]
    validator_exit_code: int
    validator_passed: bool
    sut_provenance_hash: str
    canary_attestation_hash: str
    attestation_hash: str = ""

    def __post_init__(self) -> None:
        if not self.attestation_hash:
            object.__setattr__(self, "attestation_hash", self.compute_hash())

    def compute_hash(self) -> str:
        return _digest(
            {
                "schema": "aegis-bench-execution-attestation-v3",
                "recorded_warmups": self.recorded_warmups,
                "recorded_paired_blocks": self.recorded_paired_blocks,
                "output_digest": self.output_digest,
                "per_iteration_digest_count": self.per_iteration_digest_count,
                "distinct_output_digests": self.distinct_output_digests,
                "validator_command": self.validator_command,
                "validator_exit_code": self.validator_exit_code,
                "validator_passed": self.validator_passed,
                "sut_provenance_hash": self.sut_provenance_hash,
                "canary_attestation_hash": self.canary_attestation_hash,
            }
        )

    def verify_integrity(self) -> bool:
        return (
            _is_exact_int(self.recorded_warmups)
            and self.recorded_warmups >= 0
            and _is_exact_int(self.recorded_paired_blocks)
            and self.recorded_paired_blocks >= 0
            and bool(self.output_digest.strip())
            and bool(self.sut_provenance_hash.strip())
            and bool(self.canary_attestation_hash.strip())
            and self.attestation_hash == self.compute_hash()
        )

    def as_dict(self) -> dict[str, object]:
        return {
            "recorded_warmups": self.recorded_warmups,
            "recorded_paired_blocks": self.recorded_paired_blocks,
            "output_digest": self.output_digest,
            "in_loop_output_digest": self.output_digest,
            "per_iteration_digest_count": self.per_iteration_digest_count,
            "distinct_output_digests": self.distinct_output_digests,
            "validator_command": list(self.validator_command),
            "validator_exit_code": self.validator_exit_code,
            "validator_passed": self.validator_passed,
            "sut_provenance_hash": self.sut_provenance_hash,
            "canary_attestation_hash": self.canary_attestation_hash,
            "attestation_hash": self.attestation_hash,
        }


def _serialize_validator_value(value: object) -> object:
    if isinstance(value, (bytes, bytearray)):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, (str, int, float, bool, type(None))):
        return value
    if isinstance(value, (list, tuple)):
        return [_serialize_validator_value(item) for item in cast(Sequence[object], value)]
    if isinstance(value, dict):
        return {str(k): _serialize_validator_value(v) for k, v in cast(dict[object, object], value).items()}
    return str(value)


def _run_validator_check(
    *,
    payload: object,
    output: object,
    output_digest: str,
    validator_fn: Callable[[object, object, str], bool] | None = None,
    validator_command: Sequence[str] | None = None,
    workspace_root: Path | None = None,
    timeout_seconds: float = 30.0,
    iteration_records: Sequence[dict[str, object]] | None = None,
) -> tuple[bool, int]:
    if validator_fn is not None:
        try:
            ok = bool(validator_fn(payload, output, output_digest))
            return ok, 0 if ok else 1
        except Exception:
            return False, 1
    if validator_command is not None and len(validator_command) > 0:
        env = {
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "TEMP": os.environ.get("TEMP", ""),
            "TMP": os.environ.get("TMP", ""),
            "AEGIS_BENCH_OUTPUT_DIGEST": output_digest,
        }
        stdin_doc: dict[str, object] = {
            "payload": _serialize_validator_value(payload),
            "output": _serialize_validator_value(output),
            "output_digest": output_digest,
        }
        if iteration_records is not None:
            stdin_doc["iterations"] = list(iteration_records)
        stdin_payload = json.dumps(stdin_doc, sort_keys=True)
        try:
            proc = subprocess.run(
                [str(arg) for arg in validator_command],
                input=stdin_payload,
                cwd=workspace_root,
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
            return proc.returncode == 0, int(proc.returncode)
        except OSError, subprocess.SubprocessError:
            return False, 1
    return False, 1


def run_verified_timed_loop(
    sut_fn: Callable[[Any], Any],
    payloads: Sequence[Any],
    *,
    warmups: int = 10,
    validator_fn: Callable[[object, object, str], bool] | None = None,
    validator_command: Sequence[str] | None = None,
    sut_paths: Sequence[str | Path] = (),
    sut_provenance_hash: str | None = None,
    canary_attestation_hash: str = "",
    workspace_root: Path | str | None = None,
) -> tuple[tuple[float, ...], BenchmarkExecutionAttestation]:
    """Execute a timed loop folding every iteration's real SUT output into an in-loop digest.

    Every recorded timed iteration is validated after timing completes so a SUT
    cannot return corrupted/short-circuited outputs on early iterations and only
    produce a valid result on the final iteration.
    """

    if not payloads:
        raise ValueError("payloads must be non-empty")
    if not _is_exact_int(warmups) or warmups < 0:
        raise ValueError("warmups must be a non-negative exact int")
    root = Path(workspace_root).expanduser().resolve() if workspace_root is not None else None
    for idx in range(warmups):
        _ = sut_fn(payloads[idx % len(payloads)])

    acc = InLoopOutputAccumulator()
    timings_ns: list[float] = []
    recorded_iterations: list[tuple[int, Any, Any, str, str]] = []
    for idx, payload in enumerate(payloads):
        t0 = time.perf_counter_ns()
        out = sut_fn(payload)
        iter_digest = acc.fold_iteration(idx, f"iter_{idx}", out)
        elapsed_ns = max(1, time.perf_counter_ns() - t0)
        timings_ns.append(float(elapsed_ns))
        recorded_iterations.append((idx, payload, out, iter_digest, acc.digest))

    if validator_fn is not None:
        val_ok = True
        val_rc = 0
        for _idx, payload_i, out_i, _iter_dig, running_dig in recorded_iterations:
            ok_i, rc_i = _run_validator_check(
                payload=payload_i,
                output=out_i,
                output_digest=running_dig,
                validator_fn=validator_fn,
                workspace_root=root,
            )
            if not ok_i:
                val_ok = False
                val_rc = rc_i or 1
                break
    else:
        _last_idx, last_payload, last_output, _last_iter_dig, _last_run_dig = recorded_iterations[-1]
        # Validate 100% of recorded timed iterations without subsampling so an iteration-aware
        # SUT cannot corrupt intermediate iterations while only passing sampled checkpoints.
        iter_docs: list[dict[str, object]] = [
            {
                "iteration": it_idx,
                "payload": _serialize_validator_value(it_payload),
                "output": _serialize_validator_value(it_out),
                "iter_digest": it_dig,
                "running_digest": run_dig,
            }
            for it_idx, it_payload, it_out, it_dig, run_dig in recorded_iterations
        ]
        val_ok, val_rc = _run_validator_check(
            payload=last_payload,
            output=last_output,
            output_digest=acc.digest,
            validator_command=validator_command,
            workspace_root=root,
            iteration_records=iter_docs,
        )
    resolved_sut_hash = (
        sut_provenance_hash
        if sut_provenance_hash is not None and sut_provenance_hash.strip()
        else (
            compute_sut_provenance_hash(sut_paths, workspace_root=root)
            if sut_paths
            else compute_sut_provenance_hash(
                (), extra_fingerprint=f"{sut_fn.__module__}.{getattr(sut_fn, '__qualname__', 'callable')}"
            )
        )
    )
    val_cmd_tuple = (
        tuple(str(x) for x in validator_command)
        if validator_command
        else (f"callable:{getattr(validator_fn, '__qualname__', 'validator')}",)
        if validator_fn is not None
        else ()
    )
    attestation = BenchmarkExecutionAttestation(
        recorded_warmups=warmups,
        recorded_paired_blocks=len(payloads),
        output_digest=acc.digest,
        per_iteration_digest_count=acc.iteration_count,
        distinct_output_digests=acc.distinct_digest_count,
        validator_command=val_cmd_tuple,
        validator_exit_code=val_rc,
        validator_passed=val_ok,
        sut_provenance_hash=resolved_sut_hash,
        canary_attestation_hash=canary_attestation_hash,
    )
    return tuple(timings_ns), attestation


@dataclass(frozen=True)
class BenchmarkResultV3:
    protocol_hash: str
    status: str
    distribution: DistributionV3 | None
    primary_ci: BcaConfidenceInterval | None
    trial_count: int
    valid_trial_count: int
    warmup_count: int
    paired_block_count: int
    environment_hash: str
    contamination_verdict: str
    contamination_flags: tuple[str, ...]
    failure_reasons: tuple[str, ...]
    artifact_hash: str
    truth_claim: bool = False
    host_samples: tuple[BenchmarkHostSample, ...] = ()
    primary_estimand: EstimandName = "mean"
    output_digest: str = ""
    validator_passed: bool | None = None
    sut_provenance_hash: str = ""
    canary_attestation_hash: str = ""
    enforced_gate_passed: bool = False
    unverified_gates: tuple[str, ...] = ()


@dataclass(frozen=True)
class PairedEstimandComparisonV3:
    estimand: EstimandName
    a_estimate: float
    b_estimate: float
    delta_estimate: float
    delta_ci: BcaConfidenceInterval
    ratio_estimate: float | None
    ratio_ci: BcaConfidenceInterval | None


@dataclass(frozen=True)
class PairedBenchmarkComparisonV3:
    protocol_hash: str
    metric_name: str
    status: str
    alpha: float
    resamples: int
    paired_blocks: int
    warmup_count: int
    arm_a: DistributionV3 | None
    arm_b: DistributionV3 | None
    wilcoxon: WilcoxonResult | None
    cliffs_delta: CliffsDeltaResult | None
    estimands: tuple[PairedEstimandComparisonV3, ...]
    raw_p_value: float | None
    adjusted_p_value: float | None
    sesoi_cleared: bool
    statistically_significant: bool
    practical_change_proven: bool
    environment_hash: str
    contamination_flags: tuple[str, ...]
    failure_reasons: tuple[str, ...]
    artifact_hash: str
    artifact_hash_schema: str = "aegis-paired-v3"
    contamination_verdict: str = "UNKNOWN"
    host_samples: tuple[BenchmarkHostSample, ...] = ()
    observed_block_order: tuple[str, ...] = ()
    observations_hash: str = ""
    direction: str = "higher_is_better"
    primary_estimand: EstimandName = "mean"
    effect_direction: EffectDirection = "NO_SIGNIFICANT_CHANGE"
    direction_improved: bool = False
    matched_rank_biserial: float | None = None
    practical_improvement_proven: bool = False
    holm_applied: bool = False
    holm_family_size: int = 1
    enforced_gate_passed: bool = False
    unverified_gates: tuple[str, ...] = ()
    output_digest: str = ""
    validator_command: tuple[str, ...] = ()
    validator_passed: bool | None = None
    sut_provenance_hash: str = ""
    canary_attestation_hash: str = ""
    sesoi: SesoiPolicy = field(default_factory=SesoiPolicy)
    stats_engine: str = STATS_ENGINE_PYTHON


def _primary_estimand_name(percentile: int | None) -> EstimandName:
    mapping: dict[int | None, EstimandName] = {
        None: "mean",
        50: "p50",
        90: "p90",
        95: "p95",
        99: "p99",
    }
    return mapping.get(percentile, "mean")


def _classify_paired_effect_direction(
    primary_ci: BcaConfidenceInterval,
    *,
    adjusted_p: float,
    alpha: float,
    direction: str,
) -> tuple[EffectDirection, bool]:
    ci_pos = primary_ci.ci_low > 0.0
    ci_neg = primary_ci.ci_high < 0.0
    if adjusted_p > alpha or (not ci_pos and not ci_neg):
        return "NO_SIGNIFICANT_CHANGE", False
    if direction == "lower_is_better":
        if ci_neg:
            return "IMPROVEMENT", True
        return "REGRESSION", False
    if ci_pos:
        return "IMPROVEMENT", True
    return "REGRESSION", False


def _collect_enforced_gate_gaps(
    *,
    warmups: int,
    paired_blocks: int,
    output_digest: str | None,
    validator_passed: bool | None,
    sut_provenance_hash: str | None,
    canary_attestation_hash: str | None,
    execution_attestation: BenchmarkExecutionAttestation | None,
) -> tuple[tuple[str, ...], str, bool | None, str, str, tuple[str, ...]]:
    resolved_digest = (output_digest or "").strip()
    resolved_val = validator_passed
    resolved_sut = (sut_provenance_hash or "").strip()
    resolved_canary = (canary_attestation_hash or "").strip()
    resolved_val_cmd: tuple[str, ...] = ()

    gaps: list[str] = []
    if execution_attestation is not None:
        att_digest = execution_attestation.output_digest.strip()
        att_sut = execution_attestation.sut_provenance_hash.strip()
        att_canary = execution_attestation.canary_attestation_hash.strip()
        att_val_ok = execution_attestation.validator_passed is True and execution_attestation.validator_exit_code == 0
        # Caller kwargs may NEVER override a failed or disagreeing execution attestation.
        if resolved_digest and att_digest and resolved_digest != att_digest:
            gaps.append("unbacked_declarative_counts")
        resolved_digest = att_digest or resolved_digest
        if resolved_sut and att_sut and resolved_sut != att_sut:
            gaps.append("unbacked_declarative_counts")
        resolved_sut = att_sut or resolved_sut
        if resolved_canary and att_canary and resolved_canary != att_canary:
            gaps.append("unbacked_declarative_counts")
        resolved_canary = att_canary or resolved_canary
        resolved_val = bool(att_val_ok and resolved_val is not False)
        resolved_val_cmd = execution_attestation.validator_command
        if (
            not execution_attestation.verify_integrity()
            or execution_attestation.recorded_warmups != warmups
            or execution_attestation.recorded_paired_blocks != paired_blocks
            or execution_attestation.per_iteration_digest_count < paired_blocks
        ):
            gaps.append("unbacked_declarative_counts")
        if paired_blocks >= 2 and execution_attestation.distinct_output_digests < 2:
            gaps.append("BENCH_MEMOIZATION_OR_INPUT_INSENSITIVE")
    else:
        gaps.append("unbacked_declarative_counts")

    if not resolved_digest:
        gaps.append("in_loop_output_digest_missing")
    if resolved_val is False:
        gaps.append("BENCH_VALIDATOR_FAILED")
    elif resolved_val is not True:
        gaps.append("validator_unverified")
    if not resolved_sut:
        gaps.append("sut_provenance_missing")
    if not resolved_canary:
        gaps.append("canary_attestation_missing")

    return (
        tuple(dict.fromkeys(gaps)),
        resolved_digest,
        resolved_val,
        resolved_sut,
        resolved_canary,
        resolved_val_cmd,
    )


def evaluate_benchmark_v3(
    protocol: BenchmarkProtocolV3,
    trials: Sequence[Any],
    *,
    warmups: int,
    paired_blocks: int,
    environment: EnvironmentFingerprintV3,
    baseline: float | None = None,
    contamination_flags: Sequence[str] = (),
    enforce_clean_worktree: bool = False,
    output_digest: str | None = None,
    validator_command: Sequence[str] | None = None,
    validator_passed: bool | None = None,
    sut_provenance_hash: str | None = None,
    canary_attestation_hash: str | None = None,
    execution_attestation: BenchmarkExecutionAttestation | None = None,
) -> BenchmarkResultV3:
    """Strict V3 single-arm benchmark evaluation without implicit warmup/block fabrication."""

    if type(protocol) is not BenchmarkProtocolV3:
        raise TypeError("protocol must be BenchmarkProtocolV3")
    failures: list[str] = []
    try:
        protocol.validate()
    except (TypeError, ValueError, AttributeError) as exc:
        failures.append(f"protocol_invalid:{type(exc).__name__}")

    if type(environment) is not EnvironmentFingerprintV3:
        raise TypeError("environment must be EnvironmentFingerprintV3")
    contam_verdict, env_reasons = environment.evaluate_contamination(
        enforce_clean_worktree=enforce_clean_worktree,
        required_checks=() if failures else protocol.contamination_checks,
    )
    env_hash = ""
    if contam_verdict == "CONTAMINATED":
        failures.extend(f"CONTAMINATED:{reason}" for reason in env_reasons)
    else:
        env_hash = environment.environment_hash

    if not _is_exact_int(warmups):
        failures.append("warmups_missing_or_invalid")
        actual_warmups = 0
    else:
        actual_warmups = warmups
        if actual_warmups < protocol.warmups:
            failures.append("insufficient_warmups")

    if not _is_exact_int(paired_blocks):
        failures.append("paired_blocks_missing_or_invalid")
        actual_pairs = 0
    else:
        actual_pairs = paired_blocks
        if actual_pairs < protocol.paired_blocks:
            failures.append("insufficient_paired_blocks")

    (
        unverified_gates,
        resolved_digest,
        resolved_val,
        resolved_sut,
        resolved_canary,
        _resolved_val_cmd,
    ) = _collect_enforced_gate_gaps(
        warmups=actual_warmups,
        paired_blocks=actual_pairs,
        output_digest=output_digest,
        validator_passed=validator_passed,
        sut_provenance_hash=sut_provenance_hash,
        canary_attestation_hash=canary_attestation_hash,
        execution_attestation=execution_attestation,
    )
    if resolved_val is False:
        failures.append("BENCH_VALIDATOR_FAILED")
    if protocol.ci_enforced and unverified_gates:
        failures.extend(unverified_gates)
    _ = validator_command  # accepted for parity with paired evaluator

    if type(contamination_flags) not in (list, tuple) or any(
        type(flag) is not str or not flag.strip() for flag in contamination_flags
    ):
        failures.append("contamination_flags_invalid")
        norm_contam: tuple[str, ...] = ()
    else:
        norm_contam = tuple(contamination_flags)
        if norm_contam:
            failures.append("CONTAMINATED:external_flags")

    v2_adapter = BenchmarkProtocolV2(
        name=protocol.name,
        metric=protocol.metric,
        direction=protocol.direction,
        alpha=protocol.alpha,
        min_trials=max(30, protocol.min_trials),
        warmups=max(10, protocol.warmups),
        paired_blocks=max(30, protocol.paired_blocks),
        preregistered_seeds=protocol.preregistered_seeds,
        frozen_split_hash=protocol.frozen_split_hash,
        contamination_checks=protocol.contamination_checks,
        percentile=protocol.percentile,
    )
    records: tuple[BenchmarkTrialRecord, ...] = ()
    try:
        records = _normalize_trial_records(v2_adapter, list(trials))
    except (TypeError, ValueError, AttributeError) as exc:
        failures.append(f"raw_trial_records_invalid:{type(exc).__name__}")
    values = tuple(float(r.value) for r in records if r.status == "SUCCESS" and r.value is not None)
    if len(values) < protocol.min_trials:
        failures.append("insufficient_trials")
    if records and any(r.status != "SUCCESS" for r in records):
        failures.append("trial_failures_present")

    distribution: DistributionV3 | None = None
    primary_ci: BcaConfidenceInterval | None = None
    if len(values) >= 2 and not any(r.startswith("protocol_invalid:") for r in failures):
        distribution = DistributionV3.from_samples(
            protocol.metric,
            values,
            alpha=protocol.alpha,
            resamples=protocol.bootstrap_resamples,
            min_resamples=DEFAULT_BOOTSTRAP_RESAMPLES if protocol.ci_enforced else MIN_DEV_BOOTSTRAP_RESAMPLES,
            seed=protocol.preregistered_seeds[0] if protocol.preregistered_seeds else 0xAE61_5BEE,
        )
        primary_map = {
            None: distribution.mean_ci,
            50: distribution.p50_ci,
            90: distribution.p90_ci,
            95: distribution.p95_ci,
            99: distribution.p99_ci,
        }
        primary_ci = primary_map[protocol.percentile]
        if baseline is not None:
            if not _is_finite_real(baseline):
                failures.append("baseline_invalid")
            elif (protocol.direction == "higher_is_better" and primary_ci.ci_low <= baseline) or (
                protocol.direction == "lower_is_better" and primary_ci.ci_high >= baseline
            ):
                failures.append("confidence_interval_does_not_clear_baseline")

    if contam_verdict == "CONTAMINATED" or norm_contam:
        status = "CONTAMINATED"
    elif failures:
        status = "REJECTED"
    else:
        status = "EXPLORATORY" if contam_verdict == "UNKNOWN" else "PASS"
    enforced_gate_passed = status == "PASS" and len(unverified_gates) == 0
    protocol_hash = _digest(asdict(protocol))
    artifact_hash = _digest(
        {
            "schema": "aegis-benchmark-artifact-v3",
            "protocol_hash": protocol_hash,
            "environment_hash": env_hash,
            "status": status,
            "primary_ci": asdict(primary_ci) if primary_ci is not None else None,
            "output_digest": resolved_digest,
            "sut_provenance_hash": resolved_sut,
            "canary_attestation_hash": resolved_canary,
            "enforced_gate_passed": enforced_gate_passed,
            "failures": failures,
        }
    )
    return BenchmarkResultV3(
        protocol_hash=protocol_hash,
        status=status,
        distribution=distribution,
        primary_ci=primary_ci,
        trial_count=len(records),
        valid_trial_count=len(values),
        warmup_count=actual_warmups,
        paired_block_count=actual_pairs,
        environment_hash=env_hash,
        contamination_verdict=contam_verdict,
        contamination_flags=norm_contam + env_reasons,
        failure_reasons=tuple(dict.fromkeys(failures)),
        artifact_hash=artifact_hash,
        host_samples=environment.host_samples,
        primary_estimand=_primary_estimand_name(protocol.percentile),
        output_digest=resolved_digest,
        validator_passed=resolved_val,
        sut_provenance_hash=resolved_sut,
        canary_attestation_hash=resolved_canary,
        enforced_gate_passed=enforced_gate_passed,
        unverified_gates=unverified_gates,
    )


def paired_ab_ba_schedule(blocks: int) -> tuple[str, ...]:
    """Return the V3 registered order for the planned paired blocks."""
    return tuple("AB" if index % 2 == 0 else "BA" for index in range(blocks))


def paired_benchmark_result_hash_v3(
    *,
    protocol_hash: str,
    environment_hash: str,
    observations_hash: str,
    raw_p_value: float,
    adjusted_p_value: float | None = None,
    holm_applied: bool = False,
    holm_family_size: int = 1,
    effect_direction: str = "NO_SIGNIFICANT_CHANGE",
    practical_improvement_proven: bool = False,
    enforced_gate_passed: bool = False,
    output_digest: str = "",
    sut_provenance_hash: str = "",
    canary_attestation_hash: str = "",
) -> str:
    payload: dict[str, object] = {
        "schema": PAIRED_BENCHMARK_ARTIFACT_HASH_SCHEMA,
        "protocol": protocol_hash,
        "environment": environment_hash,
        "observations": observations_hash,
        "p": raw_p_value,
        "adjusted_p_value": raw_p_value if adjusted_p_value is None else adjusted_p_value,
        "holm_applied": holm_applied,
        "holm_family_size": holm_family_size,
        "effect_direction": effect_direction,
        "practical_improvement_proven": practical_improvement_proven,
        "enforced_gate_passed": enforced_gate_passed,
    }
    if output_digest:
        payload["output_digest"] = output_digest
    if sut_provenance_hash:
        payload["sut_provenance_hash"] = sut_provenance_hash
    if canary_attestation_hash:
        payload["canary_attestation_hash"] = canary_attestation_hash
    return _digest(payload)


def evaluate_paired_benchmark_v3(
    protocol: BenchmarkProtocolV3,
    arm_a_samples: Sequence[float],
    arm_b_samples: Sequence[float],
    *,
    warmups: int,
    paired_blocks: int,
    environment: EnvironmentFingerprintV3,
    execution_order: Sequence[str] | None = None,
    enforce_clean_worktree: bool = False,
    output_digest: str | None = None,
    validator_command: Sequence[str] | None = None,
    validator_passed: bool | None = None,
    sut_provenance_hash: str | None = None,
    canary_attestation_hash: str | None = None,
    execution_attestation: BenchmarkExecutionAttestation | None = None,
) -> PairedBenchmarkComparisonV3:
    """Evaluate paired AB/BA benchmark samples with joint BCa CIs, Wilcoxon, rank-biserial, Cliff's delta & SESOI."""

    if type(protocol) is not BenchmarkProtocolV3:
        raise TypeError("protocol must be BenchmarkProtocolV3")
    failures: list[str] = []
    try:
        protocol.validate()
    except (TypeError, ValueError, AttributeError) as exc:
        failures.append(f"protocol_invalid:{type(exc).__name__}")

    if type(environment) is not EnvironmentFingerprintV3:
        raise TypeError("environment must be EnvironmentFingerprintV3")
    contam_verdict, env_reasons = environment.evaluate_contamination(
        enforce_clean_worktree=enforce_clean_worktree,
        required_checks=() if failures else protocol.contamination_checks,
    )
    env_hash = ""
    if contam_verdict == "CONTAMINATED":
        failures.extend(f"CONTAMINATED:{reason}" for reason in env_reasons)
    try:
        env_hash = environment.environment_hash
    except ValueError:
        if contam_verdict != "CONTAMINATED":
            raise

    if not _is_exact_int(warmups) or warmups < protocol.warmups:
        failures.append("insufficient_warmups")
    if not _is_exact_int(paired_blocks) or paired_blocks < protocol.paired_blocks:
        failures.append("insufficient_paired_blocks")
    elif paired_blocks > protocol.paired_blocks:
        failures.append("paired_blocks_exceed_preregistered_count")

    (
        unverified_gates,
        resolved_digest,
        resolved_val,
        resolved_sut,
        resolved_canary,
        resolved_val_cmd,
    ) = _collect_enforced_gate_gaps(
        warmups=warmups if _is_exact_int(warmups) else 0,
        paired_blocks=paired_blocks if _is_exact_int(paired_blocks) else 0,
        output_digest=output_digest,
        validator_passed=validator_passed,
        sut_provenance_hash=sut_provenance_hash,
        canary_attestation_hash=canary_attestation_hash,
        execution_attestation=execution_attestation,
    )
    if validator_command:
        resolved_val_cmd = tuple(str(x) for x in validator_command)
    if resolved_val is False:
        failures.append("BENCH_VALIDATOR_FAILED")
    if protocol.ci_enforced and unverified_gates:
        failures.extend(unverified_gates)

    vals_a_buf: list[float] = []
    vals_b_buf: list[float] = []
    try:
        vals_a_buf = list(_validate_numeric_samples(f"{protocol.metric}::arm_a", arm_a_samples, min_len=2))
        vals_b_buf = list(_validate_numeric_samples(f"{protocol.metric}::arm_b", arm_b_samples, min_len=2))
        if len(vals_a_buf) != len(vals_b_buf):
            failures.append("unequal_paired_arms")
        elif len(vals_a_buf) < protocol.min_trials:
            failures.append("insufficient_paired_observations")
    except ValueError as exc:
        failures.append(f"invalid_samples:{exc}")

    vals_a = tuple(vals_a_buf)
    vals_b = tuple(vals_b_buf)
    if len(vals_a) == len(vals_b) and _is_exact_int(paired_blocks) and paired_blocks != len(vals_a):
        failures.append("paired_block_observation_mismatch")

    normalized_order: tuple[str, ...] = ()
    if (
        not isinstance(execution_order, Sequence)
        or isinstance(execution_order, (str, bytes, bytearray))
        or any(type(item) is not str for item in execution_order)
    ):
        failures.append("non_counterbalanced_ab_ba_order")
    else:
        normalized_order = tuple(item.upper() for item in execution_order)
        ab_count = normalized_order.count("AB")
        ba_count = normalized_order.count("BA")
        if (
            len(normalized_order) != len(vals_a)
            or ab_count + ba_count != len(normalized_order)
            or abs(ab_count - ba_count) > 1
        ):
            failures.append("non_counterbalanced_ab_ba_order")
        elif normalized_order != paired_ab_ba_schedule(len(vals_a)):
            failures.append("execution_order_mismatch")
    observation_hash = _digest(
        {
            "arm_a_samples": vals_a,
            "arm_b_samples": vals_b,
            "execution_order": normalized_order,
            "warmups": warmups if _is_exact_int(warmups) else None,
            "paired_blocks": paired_blocks if _is_exact_int(paired_blocks) else None,
        }
    )
    primary_estimand = _primary_estimand_name(protocol.percentile)

    if failures or not vals_a or not vals_b:
        p_hash = _digest(asdict(protocol))
        return PairedBenchmarkComparisonV3(
            protocol_hash=p_hash,
            metric_name=protocol.metric,
            status="CONTAMINATED" if contam_verdict == "CONTAMINATED" else "REJECTED",
            alpha=protocol.alpha,
            resamples=protocol.bootstrap_resamples,
            paired_blocks=paired_blocks if _is_exact_int(paired_blocks) else 0,
            warmup_count=warmups if _is_exact_int(warmups) else 0,
            arm_a=None,
            arm_b=None,
            wilcoxon=None,
            cliffs_delta=None,
            estimands=(),
            raw_p_value=None,
            adjusted_p_value=None,
            sesoi_cleared=False,
            statistically_significant=False,
            practical_change_proven=False,
            environment_hash=env_hash,
            contamination_flags=env_reasons,
            failure_reasons=tuple(dict.fromkeys(failures)),
            artifact_hash=_digest(
                {
                    "schema": PAIRED_BENCHMARK_ARTIFACT_HASH_SCHEMA,
                    "protocol": p_hash,
                    "environment": env_hash,
                    "observations": observation_hash,
                    "failures": failures,
                }
            ),
            artifact_hash_schema=PAIRED_BENCHMARK_ARTIFACT_HASH_SCHEMA,
            contamination_verdict=contam_verdict,
            host_samples=environment.host_samples,
            observed_block_order=normalized_order,
            observations_hash=observation_hash,
            direction=protocol.direction,
            primary_estimand=primary_estimand,
            effect_direction="NO_SIGNIFICANT_CHANGE",
            direction_improved=False,
            matched_rank_biserial=None,
            practical_improvement_proven=False,
            holm_applied=False,
            holm_family_size=1,
            enforced_gate_passed=False,
            unverified_gates=unverified_gates,
            output_digest=resolved_digest,
            validator_command=resolved_val_cmd,
            validator_passed=resolved_val,
            sut_provenance_hash=resolved_sut,
            canary_attestation_hash=resolved_canary,
            sesoi=protocol.sesoi,
        )

    seed = protocol.preregistered_seeds[0]
    min_boot = DEFAULT_BOOTSTRAP_RESAMPLES if protocol.ci_enforced else MIN_DEV_BOOTSTRAP_RESAMPLES
    resamples = protocol.bootstrap_resamples
    estimand_names: tuple[EstimandName, ...] = ("mean", "p50", "p90", "p95", "p99")

    native_paired_fn = _native_bench_fn("aegis_bench_evaluate_paired_v3_json")
    all_non_negative = all(v >= 0.0 for v in vals_a) and all(v >= 0.0 for v in vals_b)
    stats_engine = STATS_ENGINE_PYTHON

    if native_paired_fn is not None and all_non_negative and resamples >= MIN_DEV_BOOTSTRAP_RESAMPLES:
        raw_paired_json = native_paired_fn(
            protocol.metric,
            list(vals_a),
            list(vals_b),
            float(protocol.alpha),
            int(resamples),
            int(seed) & _U64_MASK,
            primary_estimand,
            protocol.direction,
            float(protocol.sesoi.min_abs_cliffs_delta),
            float(protocol.sesoi.min_relative_delta),
            None,
            False,
        )
        doc = cast(dict[str, Any], json.loads(raw_paired_json))
        stats_engine = str(doc.get("stats_engine") or STATS_ENGINE_RUST)
        dist_a = _distribution_from_native_dict(cast(dict[str, Any], doc["arm_a"]), engine=stats_engine)
        dist_b = _distribution_from_native_dict(cast(dict[str, Any], doc["arm_b"]), engine=stats_engine)
        w_doc = cast(dict[str, Any], doc["wilcoxon"])
        wilcoxon = WilcoxonResult(
            n_total=int(w_doc["n_total"]),
            n_nonzero=int(w_doc["n_nonzero"]),
            w_plus=float(w_doc["w_plus"]),
            w_minus=float(w_doc["w_minus"]),
            statistic=float(w_doc["statistic"]),
            p_value=float(w_doc["p_value"]),
            hodges_lehmann_pseudomedian=float(w_doc["hodges_lehmann_pseudomedian"]),
            exact=bool(w_doc["exact"]),
        )
        c_doc = cast(dict[str, Any], doc["cliffs_delta"])
        cliff = CliffsDeltaResult(
            delta=float(c_doc["delta"]),
            abs_delta=float(c_doc["abs_delta"]),
            magnitude=str(c_doc["magnitude"]),
        )
        rank_biserial = float(doc["matched_rank_biserial"])
        paired_estimands: list[PairedEstimandComparisonV3] = []
        for raw_est in cast(list[dict[str, Any]], doc["estimands"]):
            est_name = cast(EstimandName, str(raw_est["estimand"]))
            raw_ratio_est = raw_est.get("ratio_estimate")
            raw_ratio_ci = raw_est.get("ratio_ci")
            paired_estimands.append(
                PairedEstimandComparisonV3(
                    estimand=est_name,
                    a_estimate=float(raw_est["a_estimate"]),
                    b_estimate=float(raw_est["b_estimate"]),
                    delta_estimate=float(raw_est["delta_estimate"]),
                    delta_ci=_bca_from_native_dict(
                        cast(dict[str, Any], raw_est["delta_ci"]), default_engine=stats_engine
                    ),
                    ratio_estimate=float(raw_ratio_est) if raw_ratio_est is not None else None,
                    ratio_ci=(
                        _bca_from_native_dict(cast(dict[str, Any], raw_ratio_ci), default_engine=stats_engine)
                        if isinstance(raw_ratio_ci, dict)
                        else None
                    ),
                )
            )
        a_ests = tuple(item.a_estimate for item in paired_estimands)
        delta_ests = tuple(item.delta_estimate for item in paired_estimands)
    else:
        dist_a = DistributionV3.from_samples(
            f"{protocol.metric}::arm_a",
            vals_a,
            alpha=protocol.alpha,
            resamples=resamples,
            min_resamples=min_boot,
            seed=seed ^ 0x11,
        )
        dist_b = DistributionV3.from_samples(
            f"{protocol.metric}::arm_b",
            vals_b,
            alpha=protocol.alpha,
            resamples=resamples,
            min_resamples=min_boot,
            seed=seed ^ 0x22,
        )
        wilcoxon = wilcoxon_signed_rank_test(vals_a, vals_b)
        cliff = cliffs_delta(vals_a, vals_b)
        rank_biserial = matched_rank_biserial(wilcoxon)

        a_ests = tuple(_eval_estimand(vals_a, k) for k in estimand_names)
        b_ests = tuple(_eval_estimand(vals_b, k) for k in estimand_names)
        delta_ests = tuple(b_v - a_v for a_v, b_v in zip(a_ests, b_ests, strict=True))
        ratio_ests = tuple((b_v / a_v) if a_v > 0.0 else None for a_v, b_v in zip(a_ests, b_ests, strict=True))

        first_a = vals_a[0]
        first_b = vals_b[0]
        zero_paired_diff = all(v == first_a for v in vals_a) and all(v == first_b for v in vals_b)
        n = len(vals_a)

        boot_deltas: list[list[float]] = [[] for _ in range(5)]
        boot_ratios: list[list[float]] = [[] for _ in range(5)]
        if zero_paired_diff:
            for slot in range(5):
                boot_deltas[slot] = [delta_ests[slot]] * resamples
                r_val = ratio_ests[slot]
                if r_val is not None:
                    boot_ratios[slot] = [float(r_val)] * resamples
        else:
            state = seed_from_label(protocol.metric, n, seed ^ 0xA5A5)
            n_float = float(n)
            sorted_fn = sorted
            for _ in range(resamples):
                draw_a: list[float] = []
                draw_b: list[float] = []
                sum_a = 0.0
                sum_b = 0.0
                for _i in range(n):
                    state, idx = lemire_bounded_index(state, n)
                    va = vals_a[idx]
                    vb = vals_b[idx]
                    draw_a.append(va)
                    draw_b.append(vb)
                    sum_a += va
                    sum_b += vb
                ma = sum_a / n_float
                mb = sum_b / n_float
                boot_deltas[0].append(mb - ma)
                if ratio_ests[0] is not None:
                    boot_ratios[0].append((mb / ma) if ma > 0.0 else 1.0)
                sa = sorted_fn(draw_a)
                sb = sorted_fn(draw_b)
                for slot, q in ((1, 0.50), (2, 0.90), (3, 0.95), (4, 0.99)):
                    qa = quantile_type7_sorted(sa, q)
                    qb = quantile_type7_sorted(sb, q)
                    boot_deltas[slot].append(qb - qa)
                    if ratio_ests[slot] is not None:
                        boot_ratios[slot].append((qb / qa) if qa > 0.0 else 1.0)

        k_blocks = n if n < 200 else JACKKNIFE_BLOCK_COUNT
        jack_deltas: list[list[float]] = [[] for _ in range(5)]
        jack_ratios: list[list[float]] = [[] for _ in range(5)]
        if not zero_paired_diff:
            for blk in range(k_blocks):
                start = (blk * n) // k_blocks
                end = ((blk + 1) * n) // k_blocks
                fold_a = vals_a[:start] + vals_a[end:]
                fold_b = vals_b[:start] + vals_b[end:]
                if not fold_a:
                    continue
                ma = statistics.fmean(fold_a)
                mb = statistics.fmean(fold_b)
                jack_deltas[0].append(mb - ma)
                if ratio_ests[0] is not None:
                    jack_ratios[0].append((mb / ma) if ma > 0.0 else 1.0)
                s_fa = sorted(fold_a)
                s_fb = sorted(fold_b)
                for slot, q in ((1, 0.50), (2, 0.90), (3, 0.95), (4, 0.99)):
                    qa = quantile_type7_sorted(s_fa, q)
                    qb = quantile_type7_sorted(s_fb, q)
                    jack_deltas[slot].append(qb - qa)
                    if ratio_ests[slot] is not None:
                        jack_ratios[slot].append((qb / qa) if qa > 0.0 else 1.0)

        paired_estimands = []
        for slot, est_name in enumerate(estimand_names):
            delta_ci = _finalize_bca_interval(
                f"delta_{est_name}",
                delta_ests[slot],
                boot_deltas[slot],
                jack_deltas[slot],
                protocol.alpha,
                zero_paired_diff,
            )
            r_est = ratio_ests[slot]
            ratio_ci = (
                _finalize_bca_interval(
                    f"ratio_{est_name}",
                    r_est,
                    boot_ratios[slot],
                    jack_ratios[slot],
                    protocol.alpha,
                    zero_paired_diff,
                )
                if r_est is not None
                else None
            )
            paired_estimands.append(
                PairedEstimandComparisonV3(
                    estimand=est_name,
                    a_estimate=a_ests[slot],
                    b_estimate=b_ests[slot],
                    delta_estimate=delta_ests[slot],
                    delta_ci=delta_ci,
                    ratio_estimate=r_est,
                    ratio_ci=ratio_ci,
                )
            )

    p50_rel = abs(delta_ests[1] / a_ests[1]) if abs(a_ests[1]) > 1e-12 else 0.0
    p95_rel = abs(delta_ests[3] / a_ests[3]) if abs(a_ests[3]) > 1e-12 else 0.0
    sesoi_cleared = (
        cliff.abs_delta >= protocol.sesoi.min_abs_cliffs_delta
        or max(p50_rel, p95_rel) >= protocol.sesoi.min_relative_delta
    )
    raw_p = wilcoxon.p_value
    adj_p = raw_p
    ci_excludes_zero = (
        paired_estimands[1].delta_ci.ci_low > 0.0
        or paired_estimands[1].delta_ci.ci_high < 0.0
        or paired_estimands[0].delta_ci.ci_low > 0.0
        or paired_estimands[0].delta_ci.ci_high < 0.0
    )
    statistically_significant = adj_p <= protocol.alpha and ci_excludes_zero
    status = "EXPLORATORY" if contam_verdict == "UNKNOWN" else "PASS"
    practical_proven = status == "PASS" and statistically_significant and sesoi_cleared

    primary_slot = estimand_names.index(primary_estimand)
    eff_direction, dir_improved = _classify_paired_effect_direction(
        paired_estimands[primary_slot].delta_ci,
        adjusted_p=adj_p,
        alpha=protocol.alpha,
        direction=protocol.direction,
    )
    enforced_gate_passed = status == "PASS" and len(unverified_gates) == 0
    # practical_improvement_proven requires Holm-Bonferroni family adjustment (`holm_applied == True`)
    practical_imp_proven = False

    p_hash = protocol.protocol_hash
    return PairedBenchmarkComparisonV3(
        protocol_hash=p_hash,
        metric_name=protocol.metric,
        status=status,
        alpha=protocol.alpha,
        resamples=resamples,
        paired_blocks=paired_blocks,
        warmup_count=warmups,
        arm_a=dist_a,
        arm_b=dist_b,
        wilcoxon=wilcoxon,
        cliffs_delta=cliff,
        estimands=tuple(paired_estimands),
        raw_p_value=raw_p,
        adjusted_p_value=adj_p,
        sesoi_cleared=sesoi_cleared,
        statistically_significant=statistically_significant,
        practical_change_proven=practical_proven,
        environment_hash=env_hash,
        contamination_flags=env_reasons,
        failure_reasons=(),
        artifact_hash=paired_benchmark_result_hash_v3(
            protocol_hash=p_hash,
            environment_hash=env_hash,
            observations_hash=observation_hash,
            raw_p_value=raw_p,
            adjusted_p_value=adj_p,
            holm_applied=False,
            holm_family_size=1,
            effect_direction=eff_direction,
            practical_improvement_proven=practical_imp_proven,
            enforced_gate_passed=enforced_gate_passed,
            output_digest=resolved_digest,
            sut_provenance_hash=resolved_sut,
            canary_attestation_hash=resolved_canary,
        ),
        artifact_hash_schema=PAIRED_BENCHMARK_ARTIFACT_HASH_SCHEMA,
        contamination_verdict=contam_verdict,
        host_samples=environment.host_samples,
        observed_block_order=normalized_order,
        observations_hash=observation_hash,
        direction=protocol.direction,
        primary_estimand=primary_estimand,
        effect_direction=eff_direction,
        direction_improved=dir_improved,
        matched_rank_biserial=rank_biserial,
        practical_improvement_proven=practical_imp_proven,
        holm_applied=False,
        holm_family_size=1,
        enforced_gate_passed=enforced_gate_passed,
        unverified_gates=unverified_gates,
        output_digest=resolved_digest,
        validator_command=resolved_val_cmd,
        validator_passed=resolved_val,
        sut_provenance_hash=resolved_sut,
        canary_attestation_hash=resolved_canary,
        sesoi=protocol.sesoi,
        stats_engine=stats_engine,
    )


def apply_holm_bonferroni_v3(
    comparisons: Sequence[PairedBenchmarkComparisonV3],
) -> tuple[PairedBenchmarkComparisonV3, ...]:
    """Adjust raw p-values across a family of V3 paired comparisons and re-bind artifact hashes."""

    valid_indices = [idx for idx, comp in enumerate(comparisons) if comp.raw_p_value is not None]
    family_size = len(valid_indices)
    raw_ps = [float(cast(float, comparisons[idx].raw_p_value)) for idx in valid_indices]
    adjusted = holm_bonferroni(raw_ps)
    adj_map = {orig_idx: adj_p for orig_idx, adj_p in zip(valid_indices, adjusted, strict=True)}
    out: list[PairedBenchmarkComparisonV3] = []
    for idx, comp in enumerate(comparisons):
        if idx not in adj_map or len(comp.estimands) < 2:
            out.append(comp)
            continue
        adj_p = adj_map[idx]
        ci_excludes_zero = (
            comp.estimands[1].delta_ci.ci_low > 0.0
            or comp.estimands[1].delta_ci.ci_high < 0.0
            or comp.estimands[0].delta_ci.ci_low > 0.0
            or comp.estimands[0].delta_ci.ci_high < 0.0
        )
        stat_sig = adj_p <= comp.alpha and ci_excludes_zero
        practical_change = comp.status == "PASS" and stat_sig and comp.sesoi_cleared

        primary_est = next(
            (e for e in comp.estimands if e.estimand == comp.primary_estimand),
            comp.estimands[0],
        )
        eff_dir, dir_imp = _classify_paired_effect_direction(
            primary_est.delta_ci,
            adjusted_p=adj_p,
            alpha=comp.alpha,
            direction=comp.direction,
        )
        primary_rel = (
            abs(primary_est.delta_estimate / primary_est.a_estimate) if abs(primary_est.a_estimate) > 1e-12 else 0.0
        )
        rb_abs = abs(comp.matched_rank_biserial) if comp.matched_rank_biserial is not None else 0.0
        paired_sesoi_cleared = (
            rb_abs >= comp.sesoi.min_abs_cliffs_delta and primary_rel >= comp.sesoi.min_relative_delta
        )
        practical_imp = comp.status == "PASS" and dir_imp and paired_sesoi_cleared
        new_hash = paired_benchmark_result_hash_v3(
            protocol_hash=comp.protocol_hash,
            environment_hash=comp.environment_hash,
            observations_hash=comp.observations_hash,
            raw_p_value=float(cast(float, comp.raw_p_value)),
            adjusted_p_value=adj_p,
            holm_applied=True,
            holm_family_size=family_size,
            effect_direction=eff_dir,
            practical_improvement_proven=practical_imp,
            enforced_gate_passed=comp.enforced_gate_passed,
            output_digest=comp.output_digest,
            sut_provenance_hash=comp.sut_provenance_hash,
            canary_attestation_hash=comp.canary_attestation_hash,
        )
        out.append(
            replace(
                comp,
                adjusted_p_value=adj_p,
                statistically_significant=stat_sig,
                practical_change_proven=practical_change,
                effect_direction=eff_dir,
                direction_improved=dir_imp,
                practical_improvement_proven=practical_imp,
                holm_applied=True,
                holm_family_size=family_size,
                artifact_hash=new_hash,
            )
        )
    return tuple(out)


# ---------------------------------------------------------------------------
# Open-Loop Tail Latency Harness (Zero Coordinated Omission)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LatencyPercentiles:
    count: int
    mean_ns: float
    p50_ns: float
    p90_ns: float
    p95_ns: float
    p99_ns: float
    p99_9_ns: float
    max_ns: float


class HdrHistogramLog:
    """Logarithmic HdrHistogram spanning ``1 ns .. 60 s`` at 3 decimal significant digits."""

    def __init__(self) -> None:
        self._counts: list[int] = [0] * _HDR_TOTAL_SLOTS
        self.total_count: int = 0
        self._sum_ns: int = 0
        self._min_ns: int = 1 << 63
        self._max_ns: int = 0

    @staticmethod
    def _slot_index(value_ns: int) -> int:
        clamped = 1 if value_ns < 1 else (HDR_MAX_VALUE_NS if value_ns > HDR_MAX_VALUE_NS else value_ns)
        if clamped < _HDR_SUB_BUCKET_COUNT:
            return clamped
        msb = clamped.bit_length() - 1
        bucket = msb - 10
        if bucket >= _HDR_BUCKET_COUNT:
            return _HDR_TOTAL_SLOTS - 1
        sub = clamped >> bucket
        return _HDR_SUB_BUCKET_COUNT + (bucket - 1) * _HDR_SUB_BUCKET_HALF_COUNT + (sub - _HDR_SUB_BUCKET_HALF_COUNT)

    @staticmethod
    def _slot_value_ns(idx: int) -> float:
        if idx < _HDR_SUB_BUCKET_COUNT:
            return float(idx)
        rem = idx - _HDR_SUB_BUCKET_COUNT
        bucket = 1 + rem // _HDR_SUB_BUCKET_HALF_COUNT
        sub = _HDR_SUB_BUCKET_HALF_COUNT + (rem % _HDR_SUB_BUCKET_HALF_COUNT)
        low = sub << bucket
        mid = low + (1 << (bucket - 1))
        return float(mid)

    def record_ns(self, value_ns: int) -> None:
        clamped = min(HDR_MAX_VALUE_NS, max(0, int(value_ns)))
        idx = self._slot_index(max(1, clamped))
        self._counts[idx] += 1
        self.total_count += 1
        self._sum_ns += clamped
        if clamped < self._min_ns:
            self._min_ns = clamped
        if clamped > self._max_ns:
            self._max_ns = clamped

    def quantile(self, q: float) -> float:
        if self.total_count == 0:
            return 0.0
        clamped_q = max(0.0, min(1.0, q))
        if clamped_q == 0.0:
            return float(self._min_ns)
        if clamped_q >= 1.0:
            return float(self._max_ns)
        target_rank = max(1, math.ceil(clamped_q * self.total_count))
        cumulative = 0
        for idx, cnt in enumerate(self._counts):
            if cnt == 0:
                continue
            cumulative += cnt
            if cumulative >= target_rank:
                return max(float(self._min_ns), min(float(self._max_ns), self._slot_value_ns(idx)))
        return float(self._max_ns)

    def summary(self) -> LatencyPercentiles:
        mean_ns = self._sum_ns / float(self.total_count) if self.total_count > 0 else 0.0
        return LatencyPercentiles(
            count=self.total_count,
            mean_ns=mean_ns,
            p50_ns=self.quantile(0.50),
            p90_ns=self.quantile(0.90),
            p95_ns=self.quantile(0.95),
            p99_ns=self.quantile(0.99),
            p99_9_ns=self.quantile(0.999),
            max_ns=float(self._max_ns),
        )


@dataclass(frozen=True)
class OpenLoopConfig:
    utilization_levels: tuple[float, ...] = (0.25, 0.50, 0.75, 0.90, 0.95)
    requests_per_point: int = 10_000
    epochs: int = 30
    queue_capacity: int = 4096
    worker_threads: int = 1
    request_timeout_ns: int = 5_000_000_000
    bootstrap_resamples: int = DEFAULT_BOOTSTRAP_RESAMPLES
    min_resamples: int = MIN_DEV_BOOTSTRAP_RESAMPLES
    alpha: float = 0.05
    seed: int = 0xAE61_500E_0001


@dataclass(frozen=True)
class OpenLoopUtilizationPoint:
    utilization_rho: float
    target_rate_ops_per_sec: float
    offered: int
    admitted: int
    queued: int
    completed: int
    rejected_queue_full: int
    timed_out: int
    service_latency: LatencyPercentiles
    sojourn_latency: LatencyPercentiles
    service_p99_epoch_ci: BcaConfidenceInterval | None
    sojourn_p99_epoch_ci: BcaConfidenceInterval | None


@dataclass(frozen=True)
class OpenLoopReport:
    label: str
    mu_max_ops_per_sec: float
    points: tuple[OpenLoopUtilizationPoint, ...]
    coordinated_omission_ratio_p99: float
    execution_mode: OpenLoopMode = "OPEN_LOOP_QUEUE_SIMULATION"


def generate_poisson_arrivals_ns(count: int, rate_ops_per_sec: float, *, seed: int = 0xAE61_500E) -> tuple[int, ...]:
    """Generate deterministic Poisson scheduled arrival timestamps in nanoseconds."""

    if not _is_exact_int(count) or count <= 0:
        raise ValueError("arrival count must be positive integer")
    if not _is_finite_real(rate_ops_per_sec) or rate_ops_per_sec <= 0.0:
        raise ValueError("rate_ops_per_sec must be finite and positive")
    state = seed_from_label("poisson_arrivals", count, seed)
    scale_ns = 1_000_000_000.0 / rate_ops_per_sec
    t_ns = 0.0
    out: list[int] = []
    for _ in range(count):
        state, u = uniform_open0_closed1(state)
        t_ns += -math.log(u) * scale_ns
        out.append(round(t_ns))
    return tuple(out)


def simulate_open_loop_queue(
    service_times_ns: Sequence[int],
    rate_ops_per_sec: float,
    *,
    workers: int = 1,
    queue_capacity: int = 4096,
    timeout_ns: int = 5_000_000_000,
    seed: int = 0xAE61_500E,
) -> tuple[HdrHistogramLog, HdrHistogramLog, int, int, int, int, int]:
    """Model a bounded FIFO queue under Poisson arrivals, tracking service and sojourn times."""

    if not service_times_ns:
        raise ValueError("service_times_ns must not be empty")
    if workers < 1 or queue_capacity < 1:
        raise ValueError("workers and queue_capacity must be >= 1")
    arrivals = generate_poisson_arrivals_ns(len(service_times_ns), rate_ops_per_sec, seed=seed)
    worker_free = [0] * workers
    in_flight: list[int] = []
    service_hist = HdrHistogramLog()
    sojourn_hist = HdrHistogramLog()
    admitted = 0
    queued = 0
    completed = 0
    rejected_queue_full = 0
    timed_out = 0

    for sched_ns, raw_svc_ns in zip(arrivals, service_times_ns, strict=True):
        svc_ns = max(1, int(raw_svc_ns))
        in_flight = [dep for dep in in_flight if dep > sched_ns]
        if max(0, len(in_flight) - workers) >= queue_capacity:
            rejected_queue_full += 1
            continue
        admitted += 1
        worker_idx = min(range(workers), key=lambda idx: worker_free[idx])
        start_ns = max(sched_ns, worker_free[worker_idx])
        wait_ns = start_ns - sched_ns
        if wait_ns > 0:
            queued += 1
        end_ns = start_ns + svc_ns
        worker_free[worker_idx] = end_ns
        in_flight.append(end_ns)
        if wait_ns + svc_ns > timeout_ns:
            timed_out += 1
            continue
        completed += 1
        service_hist.record_ns(svc_ns)
        sojourn_hist.record_ns(end_ns - sched_ns)

    return service_hist, sojourn_hist, admitted, queued, completed, rejected_queue_full, timed_out


class OpenLoopHarness:
    """Open-loop tail-latency harness avoiding coordinated omission."""

    @staticmethod
    def calibrate_capacity(probe_requests: int, op: Callable[[], Any]) -> float:
        if probe_requests <= 0:
            raise ValueError("probe_requests must be > 0")
        warm = min(256, max(16, probe_requests))
        for _ in range(warm):
            op()
        start = time.perf_counter_ns()
        for _ in range(probe_requests):
            op()
        elapsed_secs = max(1e-9, (time.perf_counter_ns() - start) / 1_000_000_000.0)
        return float(probe_requests) / elapsed_secs

    @classmethod
    def sweep_callable(
        cls,
        label: str,
        op: Callable[[], Any],
        *,
        config: OpenLoopConfig | None = None,
    ) -> OpenLoopReport:
        cfg = config or OpenLoopConfig()
        mu_max = cls.calibrate_capacity(min(512, max(64, cfg.requests_per_point)), op)
        points: list[OpenLoopUtilizationPoint] = []
        max_co_ratio = 1.0
        per_epoch = max(1, cfg.requests_per_point // max(1, cfg.epochs))

        for level_idx, rho in enumerate(cfg.utilization_levels):
            target_rate = max(1.0, mu_max * rho)
            arrivals = generate_poisson_arrivals_ns(
                cfg.requests_per_point,
                target_rate,
                seed=cfg.seed ^ ((level_idx + 1) * 0x9E37_79B9),
            )
            svc_hist = HdrHistogramLog()
            soj_hist = HdrHistogramLog()
            epoch_svc_hists = [HdrHistogramLog() for _ in range(cfg.epochs)]
            epoch_soj_hists = [HdrHistogramLog() for _ in range(cfg.epochs)]
            next_free_ns = 0
            admitted = 0
            queued = 0
            completed = 0
            rejected_queue_full = 0
            timed_out = 0
            in_flight: list[int] = []

            for req_idx, sched_ns in enumerate(arrivals):
                in_flight = [dep for dep in in_flight if dep > sched_ns]
                if max(0, len(in_flight) - 1) >= cfg.queue_capacity:
                    rejected_queue_full += 1
                    continue
                admitted += 1
                start_offset = max(sched_ns, next_free_ns)
                wait_ns = start_offset - sched_ns
                if wait_ns > 0:
                    queued += 1
                t0 = time.perf_counter_ns()
                op()
                svc_ns = max(1, time.perf_counter_ns() - t0)
                soj_ns = wait_ns + svc_ns
                end_ns = start_offset + svc_ns
                next_free_ns = end_ns
                in_flight.append(end_ns)
                if soj_ns > cfg.request_timeout_ns:
                    timed_out += 1
                    continue
                completed += 1
                svc_hist.record_ns(svc_ns)
                soj_hist.record_ns(soj_ns)
                ep = min(cfg.epochs - 1, req_idx // per_epoch)
                epoch_svc_hists[ep].record_ns(svc_ns)
                epoch_soj_hists[ep].record_ns(soj_ns)

            svc_summary = svc_hist.summary()
            soj_summary = soj_hist.summary()
            epoch_svc_p99 = [h.quantile(0.99) for h in epoch_svc_hists if h.total_count > 0]
            epoch_soj_p99 = [h.quantile(0.99) for h in epoch_soj_hists if h.total_count > 0]
            svc_ci = (
                bca_confidence_interval(
                    f"{label}::rho_{rho:.2f}::svc_p99",
                    epoch_svc_p99,
                    estimand="mean",
                    alpha=cfg.alpha,
                    resamples=cfg.bootstrap_resamples,
                    min_resamples=cfg.min_resamples,
                    seed=cfg.seed,
                )
                if len(epoch_svc_p99) >= 2
                else None
            )
            soj_ci = (
                bca_confidence_interval(
                    f"{label}::rho_{rho:.2f}::soj_p99",
                    epoch_soj_p99,
                    estimand="mean",
                    alpha=cfg.alpha,
                    resamples=cfg.bootstrap_resamples,
                    min_resamples=cfg.min_resamples,
                    seed=cfg.seed ^ 0x77,
                )
                if len(epoch_soj_p99) >= 2
                else None
            )
            if svc_summary.p99_ns > 0.0:
                max_co_ratio = max(max_co_ratio, soj_summary.p99_ns / svc_summary.p99_ns)
            points.append(
                OpenLoopUtilizationPoint(
                    utilization_rho=rho,
                    target_rate_ops_per_sec=target_rate,
                    offered=cfg.requests_per_point,
                    admitted=admitted,
                    queued=queued,
                    completed=completed,
                    rejected_queue_full=rejected_queue_full,
                    timed_out=timed_out,
                    service_latency=svc_summary,
                    sojourn_latency=soj_summary,
                    service_p99_epoch_ci=svc_ci,
                    sojourn_p99_epoch_ci=soj_ci,
                )
            )

        return OpenLoopReport(
            label=label,
            mu_max_ops_per_sec=mu_max,
            points=tuple(points),
            coordinated_omission_ratio_p99=max_co_ratio,
            execution_mode="OPEN_LOOP_QUEUE_SIMULATION",
        )

    @classmethod
    def sweep_concurrent(
        cls,
        label: str,
        factory: Callable[[], Callable[[], Any]],
        *,
        config: OpenLoopConfig | None = None,
    ) -> OpenLoopReport:
        """Real concurrent open-loop worker-thread pacer matching Rust ``OpenLoopHarness::sweep_closure``."""

        cfg = config or OpenLoopConfig()
        if not cfg.utilization_levels or any(
            not _is_finite_real(u) or u <= 0.0 or u >= 1.5 for u in cfg.utilization_levels
        ):
            raise ValueError("utilization_levels must be finite and in (0, 1.5)")
        if cfg.requests_per_point < 30 or cfg.epochs < 1 or cfg.queue_capacity < 1:
            raise ValueError("requests_per_point >= 30, epochs >= 1, queue_capacity >= 1 required")
        total_workers = max(1, int(cfg.worker_threads))
        cal_op = factory()
        mu_max = cls.calibrate_capacity(min(512, max(64, cfg.requests_per_point)), cal_op)
        capacity_total = mu_max * float(total_workers)

        points: list[OpenLoopUtilizationPoint] = []
        max_co_ratio = 1.0
        per_epoch = max(1, cfg.requests_per_point // max(1, cfg.epochs))

        for level_idx, rho in enumerate(cfg.utilization_levels):
            target_rate = max(1.0, capacity_total * rho)
            arrivals = generate_poisson_arrivals_ns(
                cfg.requests_per_point,
                target_rate,
                seed=cfg.seed ^ ((level_idx + 1) * 0x9E37_79B9),
            )
            req_queue: queue.Queue[int | None] = queue.Queue(maxsize=cfg.queue_capacity)
            lock = threading.Lock()
            stop_event = threading.Event()
            svc_hist = HdrHistogramLog()
            soj_hist = HdrHistogramLog()
            completed_samples: list[tuple[int, int, int]] = []
            timed_out_box = [0]
            in_flight_box = [0]
            worker_errors: list[BaseException] = []

            run_start_ns = time.perf_counter_ns()

            def _worker(
                q: queue.Queue[int | None] = req_queue,
                start_ns: int = run_start_ns,
                guard: threading.Lock = lock,
                stopper: threading.Event = stop_event,
                to_box: list[int] = timed_out_box,
                flight_box: list[int] = in_flight_box,
                s_hist: HdrHistogramLog = svc_hist,
                j_hist: HdrHistogramLog = soj_hist,
                samples_out: list[tuple[int, int, int]] = completed_samples,
                errs_out: list[BaseException] = worker_errors,
            ) -> None:
                try:
                    op = factory()
                    while True:
                        try:
                            sched_ns = q.get(timeout=0.25)
                        except queue.Empty:
                            if stopper.is_set():
                                return
                            continue
                        if sched_ns is None:
                            return
                        t0 = time.perf_counter_ns()
                        try:
                            op()
                        finally:
                            t1 = time.perf_counter_ns()
                            with guard:
                                flight_box[0] = max(0, flight_box[0] - 1)
                        svc_ns = max(1, t1 - t0)
                        end_rel_ns = max(0, t1 - start_ns)
                        soj_ns = max(svc_ns, end_rel_ns - sched_ns)
                        with guard:
                            if soj_ns > cfg.request_timeout_ns:
                                to_box[0] += 1
                            else:
                                s_hist.record_ns(svc_ns)
                                j_hist.record_ns(soj_ns)
                                ep = min(cfg.epochs - 1, len(samples_out) // per_epoch)
                                samples_out.append((ep, svc_ns, soj_ns))
                except BaseException as exc:  # pragma: no cover - surfaced after join
                    stopper.set()
                    with guard:
                        errs_out.append(exc)

            threads = [threading.Thread(target=_worker, daemon=True) for _ in range(total_workers)]
            for th in threads:
                th.start()

            admitted = 0
            queued = 0
            rejected_queue_full = 0
            for sched_ns in arrivals:
                if stop_event.is_set():
                    break
                while True:
                    elapsed = time.perf_counter_ns() - run_start_ns
                    if elapsed >= sched_ns or stop_event.is_set():
                        break
                    remaining_ns = sched_ns - elapsed
                    if remaining_ns > 500_000:
                        time.sleep((remaining_ns - 200_000) / 1_000_000_000.0)
                if stop_event.is_set():
                    break
                with lock:
                    workers_saturated = in_flight_box[0] >= total_workers
                try:
                    req_queue.put_nowait(sched_ns)
                    with lock:
                        if workers_saturated or in_flight_box[0] >= total_workers:
                            queued += 1
                        in_flight_box[0] += 1
                    admitted += 1
                except queue.Full:
                    rejected_queue_full += 1

            for _ in range(total_workers):
                if stop_event.is_set():
                    break
                try:
                    req_queue.put(None, timeout=1.0)
                except queue.Full:
                    stop_event.set()
                    break
            stop_event.set()
            for th in threads:
                th.join(timeout=30.0)
            if worker_errors:
                raise RuntimeError(f"open-loop concurrent worker failed: {worker_errors[0]}")
            if any(th.is_alive() for th in threads):
                raise RuntimeError("open-loop concurrent worker thread did not terminate before timeout")

            svc_summary = svc_hist.summary()
            soj_summary = soj_hist.summary()
            epoch_svc_hists = [HdrHistogramLog() for _ in range(cfg.epochs)]
            epoch_soj_hists = [HdrHistogramLog() for _ in range(cfg.epochs)]
            for ep_idx, s_ns, j_ns in completed_samples:
                epoch_svc_hists[ep_idx].record_ns(s_ns)
                epoch_soj_hists[ep_idx].record_ns(j_ns)
            epoch_svc_p99 = [h.quantile(0.99) for h in epoch_svc_hists if h.total_count > 0]
            epoch_soj_p99 = [h.quantile(0.99) for h in epoch_soj_hists if h.total_count > 0]
            svc_ci = (
                bca_confidence_interval(
                    f"{label}::live::rho_{rho:.2f}::svc_p99",
                    epoch_svc_p99,
                    estimand="mean",
                    alpha=cfg.alpha,
                    resamples=cfg.bootstrap_resamples,
                    min_resamples=cfg.min_resamples,
                    seed=cfg.seed,
                )
                if len(epoch_svc_p99) >= 2
                else None
            )
            soj_ci = (
                bca_confidence_interval(
                    f"{label}::live::rho_{rho:.2f}::soj_p99",
                    epoch_soj_p99,
                    estimand="mean",
                    alpha=cfg.alpha,
                    resamples=cfg.bootstrap_resamples,
                    min_resamples=cfg.min_resamples,
                    seed=cfg.seed ^ 0x77,
                )
                if len(epoch_soj_p99) >= 2
                else None
            )
            if svc_summary.p99_ns > 0.0:
                max_co_ratio = max(max_co_ratio, soj_summary.p99_ns / svc_summary.p99_ns)
            points.append(
                OpenLoopUtilizationPoint(
                    utilization_rho=rho,
                    target_rate_ops_per_sec=target_rate,
                    offered=cfg.requests_per_point,
                    admitted=admitted,
                    queued=queued,
                    completed=len(completed_samples),
                    rejected_queue_full=rejected_queue_full,
                    timed_out=timed_out_box[0],
                    service_latency=svc_summary,
                    sojourn_latency=soj_summary,
                    service_p99_epoch_ci=svc_ci,
                    sojourn_p99_epoch_ci=soj_ci,
                )
            )

        return OpenLoopReport(
            label=label,
            mu_max_ops_per_sec=mu_max,
            points=tuple(points),
            coordinated_omission_ratio_p99=max_co_ratio,
            execution_mode="LIVE_CONCURRENT_OPEN_LOOP",
        )


# ---------------------------------------------------------------------------
# Canary +25% Regression Sensitivity Self-Test & Real SUT-Bound Canary
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SutCanaryReport:
    """SUT-bound canary verifying workload scaling/perturbation, fresh-input sensitivity & validator negative control."""

    passed: bool
    mode: Literal["WORKLOAD_SCALING", "WORKTREE_SUT_PERTURBATION"]
    scaling_ratio: float
    scaling_detected: bool
    fresh_input_digests: tuple[str, ...]
    input_sensitivity_passed: bool
    valid_output_accepted: bool
    corrupted_output_rejected: bool
    error_codes: tuple[str, ...]
    sut_provenance_hash: str
    canary_attestation_hash: str
    quarantine_status: str
    acc_n_digest: str = ""
    acc_2n_digest: str = ""

    def as_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "schema": "aegis-sut-canary-report-v3",
            "passed": self.passed,
            "mode": self.mode,
            "scaling_ratio": self.scaling_ratio,
            "scaling_detected": self.scaling_detected,
            "fresh_input_digests": list(self.fresh_input_digests),
            "input_sensitivity_passed": self.input_sensitivity_passed,
            "valid_output_accepted": self.valid_output_accepted,
            "corrupted_output_rejected": self.corrupted_output_rejected,
            "error_codes": list(self.error_codes),
            "sut_provenance_hash": self.sut_provenance_hash,
            "canary_attestation_hash": self.canary_attestation_hash,
            "quarantine_status": self.quarantine_status,
        }
        if self.acc_n_digest:
            payload["acc_n_digest"] = self.acc_n_digest
        if self.acc_2n_digest:
            payload["acc_2n_digest"] = self.acc_2n_digest
        return payload


def _corrupt_output_for_negative_control(output: object) -> object:
    if isinstance(output, bytes):
        return (bytes([output[0] ^ 0xFF]) + output[1:] + b"\xa5") if output else b"\xff\xa5"
    if isinstance(output, bytearray):
        return bytearray((bytes([output[0] ^ 0xFF]) + bytes(output[1:]) + b"\xa5") if output else b"\xff\xa5")
    if isinstance(output, str):
        return f"CORRUPTED_NEGATIVE_CONTROL::{output[::-1]}::\x00"
    if isinstance(output, (int, float)) and not isinstance(output, bool):
        return float(output) + 1_234_567.25
    return {"__corrupted_negative_control__": True, "original": str(output)}


def run_sut_canary_check(
    *,
    sut_fn: Callable[[Any], Any] | None = None,
    payload_n: Any = None,
    payload_2n: Any = None,
    fresh_payloads: Sequence[Any] = (),
    validator_fn: Callable[[object, object, str], bool] | None = None,
    validator_command: Sequence[str] | None = None,
    sut_paths: Sequence[str | Path] = (),
    workspace_root: Path | str | None = None,
    sut_rel_path: str | None = None,
    perturbation_fn: Callable[[str], str] | None = None,
    bench_command: Sequence[str] | None = None,
    iterations: int = 16,
    min_scaling_ratio: float = 1.15,
    timeout_seconds: float = 30.0,
) -> SutCanaryReport:
    """Prove benchmark sensitivity against real SUT scaling/perturbation, fresh inputs, and corrupted-output rejection."""

    root = Path(workspace_root).expanduser().resolve() if workspace_root is not None else None
    error_codes: list[str] = []
    n_iters = max(8, int(iterations))

    # Mode B: Controlled SUT perturbation inside an isolated DisposableWorktree (never mutates live checkout)
    if (
        root is not None
        and sut_rel_path is not None
        and perturbation_fn is not None
        and bench_command is not None
        and len(bench_command) > 0
    ):
        from .agent_efficiency import DisposableWorktree

        sut_prov = compute_sut_provenance_hash((sut_rel_path,), workspace_root=root)
        base_samples: list[float] = []
        pert_samples: list[float] = []
        fresh_digests: list[str] = []
        valid_ok = True
        corrupted_rejected = True

        def _measure_cmd(cwd: Path, payload_tag: str) -> tuple[float, str, str]:
            env = {
                "PATH": os.environ.get("PATH", ""),
                "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
                "TEMP": os.environ.get("TEMP", ""),
                "TMP": os.environ.get("TMP", ""),
                "AEGIS_CANARY_INPUT": payload_tag,
            }
            t0 = time.perf_counter_ns()
            proc = subprocess.run(
                [str(a) for a in bench_command],
                cwd=cwd,
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
            dt = float(max(1, time.perf_counter_ns() - t0))
            if proc.returncode != 0:
                raise RuntimeError(f"canary bench_command exited with {proc.returncode}")
            return dt, proc.stdout, blake2b(proc.stdout.encode("utf-8", errors="replace"), digest_size=32).hexdigest()

        with DisposableWorktree(root, lineage="sut-canary") as wt_root:
            inputs_to_probe = list(fresh_payloads) if len(fresh_payloads) >= 2 else ["fresh-alpha", "fresh-beta"]
            for idx, inp in enumerate(inputs_to_probe):
                _, out_txt, out_dig = _measure_cmd(wt_root, str(inp))
                fresh_digests.append(out_dig)
                if validator_fn is not None or (validator_command is not None and len(validator_command) > 0):
                    ok_v, _ = _run_validator_check(
                        payload=inp,
                        output=out_txt,
                        output_digest=out_dig,
                        validator_fn=validator_fn,
                        validator_command=validator_command,
                        workspace_root=wt_root,
                        timeout_seconds=timeout_seconds,
                    )
                    if not ok_v:
                        valid_ok = False
                    if idx == 0:
                        corrupted = _corrupt_output_for_negative_control(out_txt)
                        corr_dig = blake2b(_canonical_output_bytes(corrupted), digest_size=32).hexdigest()
                        bad_ok, _ = _run_validator_check(
                            payload=inp,
                            output=corrupted,
                            output_digest=corr_dig,
                            validator_fn=validator_fn,
                            validator_command=validator_command,
                            workspace_root=wt_root,
                            timeout_seconds=timeout_seconds,
                        )
                        if bad_ok:
                            corrupted_rejected = False
                else:
                    valid_ok = False
                    corrupted_rejected = False

            _ = _measure_cmd(wt_root, "base-warmup")
            wt_iters = min(n_iters, 16)
            for idx in range(wt_iters):
                dt_base, _, _ = _measure_cmd(wt_root, f"base-{idx}")
                base_samples.append(dt_base)

            target_sut = (wt_root / sut_rel_path).resolve()
            if not target_sut.is_relative_to(wt_root) or not target_sut.is_file():
                raise ValueError(f"sut_rel_path outside DisposableWorktree or missing: {sut_rel_path}")
            original_src = target_sut.read_text(encoding="utf-8")
            perturbed_src = perturbation_fn(original_src)
            if perturbed_src == original_src:
                raise ValueError("perturbation_fn must modify the SUT source inside DisposableWorktree")
            target_sut.write_text(perturbed_src, encoding="utf-8")

            _ = _measure_cmd(wt_root, "pert-warmup")
            for idx in range(wt_iters):
                dt_pert, _, _ = _measure_cmd(wt_root, f"pert-{idx}")
                pert_samples.append(dt_pert)

        med_base = quantile_type7_sorted(sorted(base_samples), 0.50)
        med_pert = quantile_type7_sorted(sorted(pert_samples), 0.50)
        scaling_ratio = (med_pert / med_base) if med_base > 0.0 else 0.0
        scaling_detected = math.isfinite(scaling_ratio) and scaling_ratio >= min_scaling_ratio
        input_sensitivity_passed = len(fresh_digests) >= 2 and len(set(fresh_digests)) >= 2
        if not input_sensitivity_passed:
            error_codes.append("BENCH_MEMOIZATION_OR_INPUT_INSENSITIVE")
        if not valid_ok or not corrupted_rejected:
            error_codes.append("BENCH_VALIDATOR_FAILED")
        if not scaling_detected:
            error_codes.append("BENCH_CANARY_INSENSITIVE")
        passed = not error_codes
        att_hash = _digest(
            {
                "schema": "aegis-sut-canary-attestation-v3",
                "mode": "WORKTREE_SUT_PERTURBATION",
                "sut_provenance_hash": sut_prov,
                "passed": passed,
                "scaling_ratio": round(scaling_ratio, 6),
                "fresh_input_digests": fresh_digests,
                "valid_output_accepted": valid_ok,
                "corrupted_output_rejected": corrupted_rejected,
            }
        )
        return SutCanaryReport(
            passed=passed,
            mode="WORKTREE_SUT_PERTURBATION",
            scaling_ratio=scaling_ratio,
            scaling_detected=scaling_detected,
            fresh_input_digests=tuple(fresh_digests),
            input_sensitivity_passed=input_sensitivity_passed,
            valid_output_accepted=valid_ok,
            corrupted_output_rejected=corrupted_rejected,
            error_codes=tuple(dict.fromkeys(error_codes)),
            sut_provenance_hash=sut_prov,
            canary_attestation_hash=att_hash,
            quarantine_status="SENSITIVE_OK" if passed else "INSENSITIVE_TOY",
        )

    # Mode A: Direct callable workload scaling (N -> 2N) + fresh input sensitivity + corrupted output negative control
    if sut_fn is None:
        raise ValueError("sut_fn is required when not using DisposableWorktree perturbation mode")
    sut_prov = (
        compute_sut_provenance_hash(sut_paths, workspace_root=root)
        if sut_paths
        else compute_sut_provenance_hash(
            (), extra_fingerprint=f"{sut_fn.__module__}.{getattr(sut_fn, '__qualname__', 'sut_fn')}"
        )
    )
    fresh_list = list(fresh_payloads)
    fresh_digests_a: list[str] = []
    valid_accepted = True
    corrupted_rejected_a = True
    has_validator = validator_fn is not None or (validator_command is not None and len(validator_command) > 0)
    if not has_validator:
        valid_accepted = False
        corrupted_rejected_a = False

    for idx, payload in enumerate(fresh_list):
        out = sut_fn(payload)
        out_digest = blake2b(_canonical_output_bytes(out), digest_size=32).hexdigest()
        fresh_digests_a.append(out_digest)
        if has_validator:
            ok_v, _ = _run_validator_check(
                payload=payload,
                output=out,
                output_digest=out_digest,
                validator_fn=validator_fn,
                validator_command=validator_command,
                workspace_root=root,
                timeout_seconds=timeout_seconds,
            )
            if not ok_v:
                valid_accepted = False
            if idx == 0:
                corrupted = _corrupt_output_for_negative_control(out)
                corr_digest = blake2b(_canonical_output_bytes(corrupted), digest_size=32).hexdigest()
                bad_ok, _ = _run_validator_check(
                    payload=payload,
                    output=corrupted,
                    output_digest=corr_digest,
                    validator_fn=validator_fn,
                    validator_command=validator_command,
                    workspace_root=root,
                    timeout_seconds=timeout_seconds,
                )
                if bad_ok:
                    corrupted_rejected_a = False

    input_sensitivity_passed_a = len(fresh_digests_a) >= 2 and len(set(fresh_digests_a)) >= 2
    if not input_sensitivity_passed_a:
        error_codes.append("BENCH_MEMOIZATION_OR_INPUT_INSENSITIVE")
    if not valid_accepted or not corrupted_rejected_a:
        error_codes.append("BENCH_VALIDATOR_FAILED")

    # Counterbalanced AB/BA scaling timing (N vs 2N) with warmups + in-loop output accumulator
    for _ in range(2):
        _ = sut_fn(payload_n)
        _ = sut_fn(payload_2n)
    acc_n = InLoopOutputAccumulator()
    acc_2n = InLoopOutputAccumulator()
    ns_n: list[float] = []
    ns_2n: list[float] = []
    last_out_n: Any = None
    last_out_2n: Any = None
    for it in range(n_iters):
        if it % 2 == 0:
            t0 = time.perf_counter_ns()
            out_n = sut_fn(payload_n)
            acc_n.fold_iteration(it, "N", out_n)
            ns_n.append(float(max(1, time.perf_counter_ns() - t0)))
            last_out_n = out_n

            t1 = time.perf_counter_ns()
            out_2n = sut_fn(payload_2n)
            acc_2n.fold_iteration(it, "2N", out_2n)
            ns_2n.append(float(max(1, time.perf_counter_ns() - t1)))
            last_out_2n = out_2n
        else:
            t1 = time.perf_counter_ns()
            out_2n = sut_fn(payload_2n)
            acc_2n.fold_iteration(it, "2N", out_2n)
            ns_2n.append(float(max(1, time.perf_counter_ns() - t1)))
            last_out_2n = out_2n

            t0 = time.perf_counter_ns()
            out_n = sut_fn(payload_n)
            acc_n.fold_iteration(it, "N", out_n)
            ns_n.append(float(max(1, time.perf_counter_ns() - t0)))
            last_out_n = out_n

    # Also verify that the timed N and 2N outputs themselves pass the validator (outside timing)
    if has_validator:
        for scaled_payload, scaled_out, scaled_dig in (
            (payload_n, last_out_n, acc_n.digest),
            (payload_2n, last_out_2n, acc_2n.digest),
        ):
            ok_s, _ = _run_validator_check(
                payload=scaled_payload,
                output=scaled_out,
                output_digest=scaled_dig,
                validator_fn=validator_fn,
                validator_command=validator_command,
                workspace_root=root,
                timeout_seconds=timeout_seconds,
            )
            if not ok_s:
                valid_accepted = False
                if "BENCH_VALIDATOR_FAILED" not in error_codes:
                    error_codes.append("BENCH_VALIDATOR_FAILED")

    med_n = quantile_type7_sorted(sorted(ns_n), 0.50)
    med_2n = quantile_type7_sorted(sorted(ns_2n), 0.50)
    scaling_ratio_a = (med_2n / med_n) if med_n > 0.0 else 0.0
    scaling_detected_a = math.isfinite(scaling_ratio_a) and scaling_ratio_a >= min_scaling_ratio
    if not scaling_detected_a:
        error_codes.append("BENCH_CANARY_INSENSITIVE")

    passed_a = not error_codes
    att_hash_a = _digest(
        {
            "schema": "aegis-sut-canary-attestation-v3",
            "mode": "WORKLOAD_SCALING",
            "sut_provenance_hash": sut_prov,
            "passed": passed_a,
            "scaling_ratio": round(scaling_ratio_a, 6),
            "fresh_input_digests": fresh_digests_a,
            "valid_output_accepted": valid_accepted,
            "corrupted_output_rejected": corrupted_rejected_a,
            "acc_n_digest": acc_n.digest,
            "acc_2n_digest": acc_2n.digest,
        }
    )
    return SutCanaryReport(
        passed=passed_a,
        mode="WORKLOAD_SCALING",
        scaling_ratio=scaling_ratio_a,
        scaling_detected=scaling_detected_a,
        fresh_input_digests=tuple(fresh_digests_a),
        input_sensitivity_passed=input_sensitivity_passed_a,
        valid_output_accepted=valid_accepted,
        corrupted_output_rejected=corrupted_rejected_a,
        error_codes=tuple(dict.fromkeys(error_codes)),
        sut_provenance_hash=sut_prov,
        canary_attestation_hash=att_hash_a,
        quarantine_status="SENSITIVE_OK" if passed_a else "INSENSITIVE_TOY",
        acc_n_digest=acc_n.digest,
        acc_2n_digest=acc_2n.digest,
    )


@dataclass(frozen=True)
class SensitivitySelfTestReport:
    passed: bool
    injected_slowdown_factor: float
    observed_ratio: float
    adjusted_p_value: float
    cliffs_delta: float
    mean_delta_ci_low: float
    quarantine_status: str


def run_canary_sensitivity_self_test(
    *,
    resamples: int = DEFAULT_BOOTSTRAP_RESAMPLES,
    ci_enforced: bool = False,
) -> SensitivitySelfTestReport:
    """Inject a +25% regression and prove the V3 engine flags it with Holm p_adj<=0.05 & |delta|>=0.33."""

    n = 60
    state = 0xAE61_5000_CA9A_0001
    arm_a: list[float] = []
    arm_b: list[float] = []
    for _ in range(n):
        state, u1 = uniform_open0_closed1(state)
        state, u2 = uniform_open0_closed1(state)
        base = 1000.0 + (-math.log(u1)) * 120.0
        noise_b = 1.0 + (u2 - 0.5) * 0.06
        arm_a.append(base)
        arm_b.append(base * 1.25 * noise_b)

    seeds = tuple(100 + i for i in range(5))
    proto = BenchmarkProtocolV3(
        name="canary_sensitivity_self_test",
        metric="latency_ns",
        direction="lower_is_better",
        alpha=0.05,
        min_trials=n,
        warmups=10,
        paired_blocks=n,
        bootstrap_resamples=resamples,
        ci_enforced=ci_enforced,
        preregistered_seeds=seeds,
        frozen_split_hash="canary-split-v3",
        contamination_checks=("load_avg", "leak"),
    )
    env = EnvironmentFingerprintV3.capture(
        network_policy="offline",
        rustc_version="self-test",
        pre_run_load_avg=0.05,
        post_run_load_avg=0.05,
    )
    comp = evaluate_paired_benchmark_v3(
        proto,
        arm_a,
        arm_b,
        warmups=10,
        paired_blocks=n,
        environment=env,
        execution_order=paired_ab_ba_schedule(n),
    )
    adjusted = apply_holm_bonferroni_v3([comp])[0]
    assert adjusted.adjusted_p_value is not None
    assert adjusted.cliffs_delta is not None
    mean_est = adjusted.estimands[0]
    passed = (
        adjusted.status == "PASS"
        and adjusted.adjusted_p_value <= 0.05
        and adjusted.cliffs_delta.abs_delta >= 0.33
        and adjusted.practical_change_proven
        and mean_est.delta_ci.ci_low > 0.0
    )
    return SensitivitySelfTestReport(
        passed=passed,
        injected_slowdown_factor=1.25,
        observed_ratio=mean_est.ratio_estimate or 0.0,
        adjusted_p_value=adjusted.adjusted_p_value,
        cliffs_delta=adjusted.cliffs_delta.delta,
        mean_delta_ci_low=mean_est.delta_ci.ci_low,
        quarantine_status="SENSITIVE_OK" if passed else "INSENSITIVE_TOY",
    )


# ---------------------------------------------------------------------------
# Preserved Legacy V2 Primitives (Upgraded CI Engine honoring alpha & quantiles)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BenchmarkProtocolV2:
    name: str
    metric: str
    direction: str = "higher_is_better"
    alpha: float = 0.05
    min_trials: int = 30
    warmups: int = 10
    paired_blocks: int = 30
    preregistered_seeds: tuple[int, ...] = ()
    frozen_split_hash: str = ""
    contamination_checks: tuple[str, ...] = ()
    percentile: int | None = None

    def validate(self) -> None:
        if (
            type(self.name) is not str
            or type(self.metric) is not str
            or type(self.direction) is not str
            or type(self.frozen_split_hash) is not str
            or not self.name.strip()
            or not self.metric.strip()
            or not self.frozen_split_hash.strip()
        ):
            raise ValueError("benchmark name and metric are required")
        if self.direction not in {"higher_is_better", "lower_is_better"}:
            raise ValueError("benchmark direction must be explicit")
        if not _is_finite_real(self.alpha) or not 0 < self.alpha < 0.5:
            raise ValueError("alpha must be in (0, 0.5)")
        if (
            not _is_exact_int(self.min_trials)
            or not _is_exact_int(self.warmups)
            or not _is_exact_int(self.paired_blocks)
            or self.min_trials < 30
            or self.warmups < 10
            or self.paired_blocks < 30
        ):
            raise ValueError("strict benchmark requires >=30 trials, >=10 warmups and >=30 paired blocks")
        if type(self.preregistered_seeds) not in (list, tuple):
            raise ValueError("preregistered benchmark seeds must be an integer sequence")
        if len(self.preregistered_seeds) < 5:
            raise ValueError("stochastic benchmark requires at least five preregistered seeds")
        if any(not _is_exact_int(seed) for seed in self.preregistered_seeds):
            raise ValueError("preregistered benchmark seeds must be integers")
        if len(set(self.preregistered_seeds)) != len(self.preregistered_seeds):
            raise ValueError("preregistered benchmark seeds must be unique")
        if type(self.contamination_checks) not in (list, tuple):
            raise ValueError("contamination checks must be a string sequence")
        if not self.contamination_checks or any(
            type(item) is not str or not item.strip() for item in self.contamination_checks
        ):
            raise ValueError("contamination checks must be declared")
        if self.percentile is not None and (
            not _is_exact_int(self.percentile) or self.percentile not in {50, 90, 95, 99}
        ):
            raise ValueError("only declared percentile metrics are supported")
        if self.percentile == 99 and self.min_trials < 1000:
            raise ValueError("p99 requires at least 1000 valid observations")

    @property
    def protocol_hash(self) -> str:
        self.validate()
        return _digest(self)


@dataclass(frozen=True)
class EnvironmentFingerprint:
    """Stable, explicit environment binding for benchmark evidence."""

    os_name: str
    os_release: str
    architecture: str
    python_version: str
    cpu_model: str
    logical_cpus: int
    container_image: str
    gpu_driver: str
    locale_name: str
    network_policy: str

    @classmethod
    def capture(
        cls,
        *,
        network_policy: str,
        container_image: str | None = None,
        gpu_driver: str | None = None,
    ) -> EnvironmentFingerprint:
        """Capture deterministic host metadata; no wall-clock value is included."""

        detected_locale = locale.getpreferredencoding(False) or "unknown"
        return cls(
            os_name=platform.system() or "unknown",
            os_release=platform.release() or "unknown",
            architecture=platform.machine() or "unknown",
            python_version=platform.python_version(),
            cpu_model=platform.processor() or "unknown",
            logical_cpus=os.cpu_count() or 1,
            container_image=container_image or os.environ.get("AEGIS_CONTAINER_IMAGE", "unknown"),
            gpu_driver=gpu_driver or os.environ.get("AEGIS_GPU_DRIVER", "unknown"),
            locale_name=detected_locale,
            network_policy=network_policy,
        )

    def validate(self) -> None:
        fields = (
            self.os_name,
            self.os_release,
            self.architecture,
            self.python_version,
            self.cpu_model,
            self.container_image,
            self.gpu_driver,
            self.locale_name,
            self.network_policy,
        )
        if (
            any(type(field) is not str or not field.strip() for field in fields)
            or not _is_exact_int(self.logical_cpus)
            or self.logical_cpus < 1
        ):
            raise ValueError("benchmark environment fingerprint is incomplete")

    @property
    def environment_hash(self) -> str:
        self.validate()
        return _digest({"schema": "aegis-environment-fingerprint-v1", **asdict(self)})


@dataclass(frozen=True)
class BenchmarkTrialRecord:
    """Immutable raw record for one item/trial/seed attempt."""

    item_id: str
    trial_index: int
    seed: int
    status: str = "SUCCESS"
    value: float | None = None
    error_class: str = ""
    artifact_hash: str = ""

    def validate(self) -> None:
        if (
            type(self.item_id) is not str
            or type(self.status) is not str
            or type(self.error_class) is not str
            or type(self.artifact_hash) is not str
            or not self.item_id.strip()
            or type(self.trial_index) is not int
            or self.trial_index < 0
            or type(self.seed) is not int
            or self.status not in _TRIAL_STATUSES
        ):
            raise ValueError("benchmark trial identity or status is invalid")
        if self.status == "SUCCESS":
            if self.value is None or not _is_finite_real(self.value):
                raise ValueError("successful benchmark trial requires a finite value")
        elif self.value is not None:
            if not _is_finite_real(self.value):
                raise ValueError("failed benchmark trial cannot carry a non-numeric value")
            raise ValueError("failed benchmark trial cannot carry a metric value")
        if self.status != "SUCCESS" and not self.error_class.strip():
            raise ValueError("failed benchmark trial requires an error class")

    @property
    def key(self) -> tuple[str, int, int]:
        return self.item_id, self.trial_index, self.seed


@dataclass(frozen=True)
class BenchmarkResultV2:
    protocol_hash: str
    status: str
    estimate: float | None
    ci_low: float | None
    ci_high: float | None
    trial_count: int
    warmup_count: int
    paired_block_count: int
    raw_trial_hash: str
    contamination_flags: tuple[str, ...]
    failure_reasons: tuple[str, ...]
    truth_claim: bool = False
    raw_trials: tuple[float, ...] = ()
    environment_hash: str = ""
    validator_hash: str = ""
    artifact_hash: str = ""
    valid_trial_count: int = 0
    raw_records: tuple[BenchmarkTrialRecord, ...] = ()
    validator_version: str = ""


def _run_isolated_validator(
    command: Sequence[str] | str | bytes,
    *,
    values: tuple[float, ...],
    protocol_hash: str,
    raw_trial_hash: str,
    timeout_seconds: float,
    max_output_bytes: int,
) -> tuple[bool, str, str]:
    """Run a harness-owned validator outside the candidate process."""

    if type(command) not in (list, tuple):
        raise ValueError("hidden validator command must be a non-empty argv sequence")
    raw_command = tuple(cast(Sequence[Any], command))
    if not raw_command or any(type(part) is not str or not part.strip() for part in raw_command):
        raise ValueError("hidden validator command must be a non-empty argv sequence")
    argv = tuple(cast(str, part) for part in raw_command)
    if not _is_finite_real(timeout_seconds) or timeout_seconds <= 0:
        raise ValueError("hidden validator timeout must be finite and positive")
    raw_output_limit: Any = max_output_bytes
    if not _is_exact_int(raw_output_limit) or not 1 <= raw_output_limit <= 1_048_576:
        raise ValueError("hidden validator output limit is invalid")

    input_hash = _digest(values)
    payload = json.dumps(
        {
            "schema": "aegis-hidden-validator-input-v1",
            "protocol_hash": protocol_hash,
            "raw_trial_hash": raw_trial_hash,
            "values": values,
            "input_hash": input_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0
    process: subprocess.Popen[str] | None = None
    try:
        process = subprocess.Popen(
            list(argv),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="strict",
            shell=False,
            start_new_session=os.name != "nt",
            creationflags=creationflags,
        )
        stdout, stderr = process.communicate(payload, timeout=timeout_seconds)
    except subprocess.TimeoutExpired as exc:
        assert process is not None
        with contextlib.suppress(OSError):
            process.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.communicate(timeout=1.0)
        raise TimeoutError("hidden validator timed out") from exc
    except (OSError, UnicodeError) as exc:
        raise RuntimeError(f"hidden validator execution failed: {type(exc).__name__}") from exc
    assert process is not None
    if len(stdout.encode("utf-8")) > max_output_bytes or len(stderr.encode("utf-8")) > max_output_bytes:
        raise RuntimeError("hidden validator output exceeded limit")
    if process.returncode != 0:
        raise RuntimeError(f"hidden validator exited with status {process.returncode}")
    try:
        result = json.loads(stdout)
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise ValueError("hidden validator returned invalid JSON") from exc
    if not isinstance(result, dict):
        raise ValueError("hidden validator result must be an object")
    result_mapping = cast(dict[str, Any], result)
    if result_mapping.get("schema") != "aegis-hidden-validator-result-v1":
        raise ValueError("hidden validator result schema is invalid")
    if not isinstance(result_mapping.get("valid"), bool):
        raise ValueError("hidden validator result verdict must be boolean")
    if result_mapping.get("input_hash") != input_hash:
        raise ValueError("hidden validator input hash mismatch")
    validator_version = result_mapping.get("validator_version")
    if not isinstance(validator_version, str) or not validator_version.strip():
        raise ValueError("hidden validator version is required")
    return (
        cast(bool, result_mapping["valid"]),
        validator_version,
        _digest(
            {
                "kind": "isolated-process",
                "command": list(argv),
                "validator_version": validator_version,
                "input_hash": input_hash,
            }
        ),
    )


def _normalize_trial_records(
    protocol: BenchmarkProtocolV2,
    trials: list[Any] | tuple[Any, ...],
) -> tuple[BenchmarkTrialRecord, ...]:
    """Normalize scalar compatibility inputs without dropping failed attempts."""

    if type(protocol) is not BenchmarkProtocolV2:
        raise TypeError("benchmark protocol must be BenchmarkProtocolV2")
    if type(trials) not in (list, tuple):
        raise TypeError("benchmark trials must be a list or tuple")
    if type(protocol.preregistered_seeds) not in (list, tuple):
        raise ValueError("benchmark protocol seeds must be a sequence")
    records: list[BenchmarkTrialRecord] = []
    seeds = protocol.preregistered_seeds or (0,)
    for index, raw in enumerate(trials):
        if isinstance(raw, BenchmarkTrialRecord):
            record = raw
        elif type(raw) is dict:
            mapping = cast(dict[str, Any], raw)
            raw_status = mapping.get("status", "SUCCESS")
            if type(raw_status) is not str or raw_status not in _TRIAL_STATUSES:
                raise ValueError("benchmark trial status must be an uppercase known status")
            status = raw_status
            raw_value = mapping.get("value", mapping.get("metric"))
            value: float | None
            error_class = mapping.get("error_class", "")
            if type(error_class) is not str:
                raise ValueError("benchmark trial error class must be a string")
            item_id = mapping.get("item_id", f"item-{index}")
            trial_index = mapping.get("trial_index", index)
            seed = mapping.get("seed", seeds[index % len(seeds)])
            artifact_hash = mapping.get("artifact_hash", "")
            if (
                type(item_id) is not str
                or type(trial_index) is not int
                or type(seed) is not int
                or type(artifact_hash) is not str
            ):
                raise ValueError("benchmark trial identity and artifact metadata types are invalid")
            if status == "SUCCESS":
                if _is_finite_real(raw_value):
                    value = raw_value
                else:
                    value = None
                    status = "ERROR"
                    error_class = error_class or "non_numeric_value"
            else:
                value = raw_value
            record = BenchmarkTrialRecord(
                item_id=item_id,
                trial_index=trial_index,
                seed=seed,
                status=status,
                value=value,
                error_class=error_class,
                artifact_hash=artifact_hash,
            )
        else:
            if _is_finite_real(raw):
                value = raw
                status = "SUCCESS"
                error_class = ""
            else:
                value = None
                status = "ERROR"
                error_class = "non_numeric_value"
            record = BenchmarkTrialRecord(
                item_id=f"item-{index}",
                trial_index=index,
                seed=seeds[index % len(seeds)],
                status=status,
                value=value,
                error_class=error_class,
            )
        record.validate()
        if record.seed not in protocol.preregistered_seeds:
            raise ValueError("benchmark trial seed is not preregistered")
        records.append(record)
    keys = [record.key for record in records]
    if len(keys) != len(set(keys)):
        raise ValueError("benchmark trial identity is duplicated")
    return tuple(records)


def evaluate_benchmark(
    protocol: BenchmarkProtocolV2,
    trials: list[Any] | tuple[Any, ...],
    *,
    baseline: float | None = None,
    contamination_flags: tuple[str, ...] = (),
    paired_blocks: int | None = None,
    warmups: int | None = None,
    environment_hash: str = "",
    environment: EnvironmentFingerprint | None = None,
    validator: Any | None = None,
    validator_command: Sequence[str] | None = None,
    validator_timeout_seconds: float = 5.0,
    validator_max_output_bytes: int = 65_536,
) -> BenchmarkResultV2:
    """Evaluate raw trials using exact BCa bootstrap honoring ``protocol.alpha`` and declared percentiles."""

    failures: list[str] = []
    if type(protocol) is not BenchmarkProtocolV2:
        raise TypeError("benchmark protocol must be BenchmarkProtocolV2")
    try:
        protocol.validate()
    except (TypeError, ValueError, AttributeError) as exc:
        failures.append(f"protocol_invalid:{type(exc).__name__}")
    min_trials = protocol.min_trials if _is_exact_int(protocol.min_trials) else 30
    required_warmups = protocol.warmups if _is_exact_int(protocol.warmups) else 10
    required_pairs = protocol.paired_blocks if _is_exact_int(protocol.paired_blocks) else 30
    direction = protocol.direction if type(protocol.direction) is str else "higher_is_better"
    valid_alpha = protocol.alpha if _is_finite_real(protocol.alpha) and 0.0 < protocol.alpha < 0.5 else 0.05

    normalized_environment_hash = environment_hash if type(environment_hash) is str else ""
    if type(environment_hash) is not str:
        failures.append("environment_hash_invalid")

    if environment is not None:
        if type(environment) is not EnvironmentFingerprint:
            failures.append("environment_invalid")
        else:
            try:
                captured_hash = environment.environment_hash
                if normalized_environment_hash and normalized_environment_hash != captured_hash:
                    failures.append("environment_hash_mismatch")
                normalized_environment_hash = captured_hash
            except (TypeError, ValueError, AttributeError) as exc:
                failures.append(f"environment_invalid:{type(exc).__name__}")

    records: tuple[BenchmarkTrialRecord, ...]
    try:
        records = _normalize_trial_records(protocol, trials)
    except (TypeError, ValueError, OverflowError, AttributeError) as exc:
        records = ()
        failures.append(f"raw_trial_records_invalid:{type(exc).__name__}")
    values = tuple(float(record.value) for record in records if record.status == "SUCCESS" and record.value is not None)
    if not values:
        failures.append("raw_trials_empty_or_non_finite")
    if len(values) < min_trials:
        failures.append("insufficient_trials")
    if records and any(record.status != "SUCCESS" for record in records):
        failures.append("trial_failures_present")
    if warmups is not None and not _is_exact_int(warmups):
        failures.append("warmups_invalid")
    if paired_blocks is not None and not _is_exact_int(paired_blocks):
        failures.append("paired_blocks_invalid")
    actual_warmups = required_warmups if warmups is None or not _is_exact_int(warmups) else warmups
    actual_pairs = required_pairs if paired_blocks is None or not _is_exact_int(paired_blocks) else paired_blocks
    if actual_warmups < required_warmups:
        failures.append("insufficient_warmups")
    if actual_pairs < required_pairs:
        failures.append("insufficient_paired_blocks")
    if type(contamination_flags) not in (list, tuple) or any(
        type(flag) is not str or not flag.strip() for flag in contamination_flags
    ):
        failures.append("contamination_flags_invalid")
        normalized_contamination_flags: tuple[str, ...] = ()
    else:
        normalized_contamination_flags = tuple(contamination_flags)
    if normalized_contamination_flags:
        failures.append("contamination_detected")
    if baseline is not None and not _is_finite_real(baseline):
        failures.append("baseline_invalid")
        normalized_baseline: float | None = None
    else:
        normalized_baseline = baseline
    if not normalized_environment_hash.strip():
        failures.append("environment_hash_missing")

    validator_hash = ""
    validator_version = ""
    if validator is not None and validator_command is not None:
        failures.append("multiple_validator_modes")
    if validator is not None:
        if not callable(validator):
            failures.append("hidden_validator_not_callable")
        else:
            validator_hash = _digest({"validator": getattr(validator, "__qualname__", repr(validator))})
            try:
                verdict = validator(values)
                if type(verdict) is not bool:
                    failures.append("hidden_validator_verdict_invalid")
                elif not verdict:
                    failures.append("hidden_validator_rejected")
            except Exception as exc:
                failures.append(f"hidden_validator_failed:{type(exc).__name__}")
    elif validator_command is not None:
        try:
            validated, validator_version, validator_hash = _run_isolated_validator(
                validator_command,
                values=values,
                protocol_hash=protocol.protocol_hash,
                raw_trial_hash=_digest(records),
                timeout_seconds=validator_timeout_seconds,
                max_output_bytes=validator_max_output_bytes,
            )
            if not validated:
                failures.append("hidden_validator_rejected")
        except (RuntimeError, TimeoutError, TypeError, ValueError) as exc:
            failures.append(f"hidden_validator_failed:{type(exc).__name__}")

    estimate: float | None = None
    ci_low: float | None = None
    ci_high: float | None = None
    percentile = (
        protocol.percentile if _is_exact_int(protocol.percentile) and protocol.percentile in {50, 90, 95, 99} else None
    )
    percentile_estimand_map: dict[int | None, EstimandName] = {
        None: "mean",
        50: "p50",
        90: "p90",
        95: "p95",
        99: "p99",
    }
    estimand = percentile_estimand_map[percentile]
    if values:
        if len(values) > 1:
            bca = bca_confidence_interval(
                protocol.metric if type(protocol.metric) is str and protocol.metric.strip() else "metric",
                values,
                estimand=estimand,
                alpha=valid_alpha,
                resamples=MIN_DEV_BOOTSTRAP_RESAMPLES,
                min_resamples=MIN_DEV_BOOTSTRAP_RESAMPLES,
                seed=protocol.preregistered_seeds[0]
                if type(protocol.preregistered_seeds) in (list, tuple)
                and protocol.preregistered_seeds
                and _is_exact_int(protocol.preregistered_seeds[0])
                else 0xAE61_5BEE,
            )
            estimate = bca.estimate
            ci_low = bca.ci_low
            ci_high = bca.ci_high
        else:
            estimate = _eval_estimand(values, estimand)
            ci_low = ci_high = estimate

    if normalized_baseline is not None and estimate is not None:
        if direction == "higher_is_better" and ci_low is not None and ci_low <= normalized_baseline:
            failures.append("confidence_interval_does_not_clear_baseline")
        if direction == "lower_is_better" and ci_high is not None and ci_high >= normalized_baseline:
            failures.append("confidence_interval_does_not_clear_baseline")
    status = "REJECTED" if failures else "PASS"
    try:
        protocol_hash = protocol.protocol_hash
    except TypeError, ValueError, AttributeError:
        protocol_hash = _digest(protocol)
    raw_trial_hash = _digest(records)
    artifact_hash = _digest(
        {
            "schema": "aegis-benchmark-artifact-v2",
            "protocol_hash": protocol_hash,
            "raw_records": records,
            "baseline": normalized_baseline,
            "environment_hash": normalized_environment_hash,
            "validator_hash": validator_hash,
            "validator_version": validator_version,
            "contamination_flags": normalized_contamination_flags,
            "status": status,
        }
    )
    return BenchmarkResultV2(
        protocol_hash=protocol_hash,
        status=status,
        estimate=estimate,
        ci_low=ci_low,
        ci_high=ci_high,
        trial_count=len(records),
        warmup_count=actual_warmups,
        paired_block_count=actual_pairs,
        raw_trial_hash=raw_trial_hash,
        contamination_flags=normalized_contamination_flags,
        failure_reasons=tuple(dict.fromkeys(failures)),
        raw_trials=values,
        environment_hash=normalized_environment_hash,
        validator_hash=validator_hash,
        artifact_hash=artifact_hash,
        valid_trial_count=len(values),
        raw_records=records,
        validator_version=validator_version,
    )


__all__ = [
    "DEFAULT_BOOTSTRAP_RESAMPLES",
    "HDR_MAX_VALUE_NS",
    "JACKKNIFE_BLOCK_COUNT",
    "MIN_DEV_BOOTSTRAP_RESAMPLES",
    "PAIRED_BENCHMARK_ARTIFACT_HASH_SCHEMA",
    "STATS_ENGINE_PYTHON",
    "STATS_ENGINE_RUST",
    "BcaConfidenceInterval",
    "BenchmarkExecutionAttestation",
    "BenchmarkHostSample",
    "BenchmarkProtocolV2",
    "BenchmarkProtocolV3",
    "BenchmarkResultV2",
    "BenchmarkResultV3",
    "BenchmarkTrialRecord",
    "CliffsDeltaResult",
    "DistributionV3",
    "EffectDirection",
    "EnvironmentFingerprint",
    "EnvironmentFingerprintV3",
    "HdrHistogramLog",
    "InLoopOutputAccumulator",
    "LatencyPercentiles",
    "MannWhitneyResult",
    "McNemarResult",
    "NewcombeWilsonDiffCi",
    "OpenLoopConfig",
    "OpenLoopHarness",
    "OpenLoopMode",
    "OpenLoopReport",
    "OpenLoopUtilizationPoint",
    "PairedBenchmarkComparisonV3",
    "PairedEstimandComparisonV3",
    "SensitivitySelfTestReport",
    "SesoiPolicy",
    "SutCanaryReport",
    "WilcoxonResult",
    "WilsonScoreCi",
    "apply_holm_bonferroni_v3",
    "bca_confidence_interval",
    "cliffs_delta",
    "compute_sut_provenance_hash",
    "evaluate_benchmark",
    "evaluate_benchmark_v3",
    "evaluate_paired_benchmark_v3",
    "exact_mcnemar_test",
    "generate_poisson_arrivals_ns",
    "get_benchmark_stats_engine",
    "hodges_lehmann_pseudomedian",
    "holm_bonferroni",
    "holm_bonferroni_with_provenance",
    "lemire_bounded_index",
    "mann_whitney_u_test",
    "matched_rank_biserial",
    "newcombe_wilson_diff_ci",
    "normal_cdf",
    "normal_inv_cdf",
    "paired_ab_ba_schedule",
    "pass_at_k_with_bca_ci",
    "quantile_type7_sorted",
    "run_canary_sensitivity_self_test",
    "run_sut_canary_check",
    "run_verified_timed_loop",
    "seed_from_label",
    "simulate_open_loop_queue",
    "splitmix64_next",
    "unbiased_pass_at_k",
    "uniform_open0_closed1",
    "wilcoxon_signed_rank_test",
    "wilson_score_ci",
]
