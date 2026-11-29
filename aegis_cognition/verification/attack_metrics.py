"""Fail-closed regex-allowlisted attack & verification metrics (zero path/URL/secret leakage)."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field

_METRIC_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,48}$")
_SAFE_LABEL_VALUE_RE = re.compile(r"^[a-zA-Z0-9_-]{1,48}$")
_FORBIDDEN_LEAK_RE = re.compile(
    r"(https?://|ftp://|[A-Za-z]:\\|/(?:Users|home|tmp|var|etc)/|\b\d{1,3}(?:\.\d{1,3}){3}\b"
    r"|\b[a-z0-9-]+\.(?:com|net|org|io|local|internal)\b|api[_-]?key|secret|bearer\s+|<script|select\s+)",
    re.IGNORECASE,
)


class MetricLeakViolationError(ValueError):
    """Raised when telemetry attempts to emit disallowed paths, hosts, IPs, secrets, or payloads."""


@dataclass(frozen=True)
class AttackMetricSample:
    name: str
    value: float
    labels: dict[str, str]

    def validate(self) -> None:
        if not _METRIC_NAME_RE.match(self.name):
            raise MetricLeakViolationError(f"metric name fails allowlist: {self.name!r}")
        if type(self.value) not in (int, float) or isinstance(self.value, bool) or not math.isfinite(float(self.value)):
            raise MetricLeakViolationError("metric value must be finite number")
        for key, raw_val in self.labels.items():
            if not _METRIC_NAME_RE.match(key):
                raise MetricLeakViolationError(f"label key fails allowlist: {key!r}")
            if _FORBIDDEN_LEAK_RE.search(raw_val) or not _SAFE_LABEL_VALUE_RE.match(raw_val):
                raise MetricLeakViolationError(f"label value fails allowlist or leak check: {key}")


@dataclass
class AllowlistedAttackMetrics:
    """Fail-closed bounded metrics sink allowing only safe enum labels and finite counters."""

    samples: list[AttackMetricSample] = field(default_factory=lambda: list[AttackMetricSample]())

    def record(self, name: str, value: float, *, labels: dict[str, str] | None = None) -> AttackMetricSample:
        clean_labels = dict(labels or {})
        sample = AttackMetricSample(name=name, value=float(value), labels=clean_labels)
        sample.validate()
        self.samples.append(sample)
        return sample


__all__ = [
    "AllowlistedAttackMetrics",
    "AttackMetricSample",
    "MetricLeakViolationError",
]
