"""OASIS SARIF 2.1.0 exporter with GitHub primaryLocationLineHash & deterministic IDs."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from .contracts import canonical_hash

if TYPE_CHECKING:
    from .audit_ledger import AuditFindingRecord

SARIF_SCHEMA_2_1_0 = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
SARIF_VERSION = "2.1.0"


def primary_location_line_hash(source_text: str, start_line: int, *, window_lines: int = 100) -> str:
    """Compute GitHub-compatible 100-line context primaryLocationLineHash with mod-37 normalization."""
    if start_line < 1:
        raise ValueError("start_line must be >= 1")
    lines = source_text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    idx = min(max(0, start_line - 1), max(0, len(lines) - 1))
    half = window_lines // 2
    lo = max(0, idx - half)
    hi = min(len(lines), lo + window_lines)
    window = [line.strip() for line in lines[lo:hi]]
    # Deterministic mod-37 rolling context digest folded with SHA-256 over the 100-line window.
    rolling = 0
    for line in window:
        line_sum = sum((pos + 1) * ord(ch) for pos, ch in enumerate(line)) % 37
        rolling = (rolling * 37 + line_sum) & 0xFFFFFFFFFFFFFFFF
    digest = hashlib.sha256(
        f"{rolling}:{'\n'.join(window)}:{lines[idx].strip() if lines else ''}".encode()
    ).hexdigest()[:16]
    return f"{digest}:1"


def deterministic_finding_ids(
    *,
    rule_id: str,
    artifact_uri: str,
    start_line: int,
    line_hash: str,
) -> tuple[str, str, str]:
    """Return `(csf_id, occ_id, rule_fingerprint)` deterministically from location & context hash."""
    csf_digest = canonical_hash({"rule_id": rule_id, "artifact_uri": artifact_uri, "line_hash": line_hash})
    occ_digest = canonical_hash(
        {"csf": csf_digest, "artifact_uri": artifact_uri, "start_line": start_line, "line_hash": line_hash}
    )
    return (
        f"csf_{csf_digest[:12]}",
        f"occ_{occ_digest[:12]}",
        f"aegis/v1:sha256:{occ_digest}",
    )


@dataclass(frozen=True)
class SarifFinding:
    rule_id: str
    message: str
    artifact_uri: str
    start_line: int
    source_text: str
    level: str = "error"  # "error" | "warning" | "note"
    cwe: str | None = None
    verified: bool = True

    def validate(self) -> None:
        if self.level not in {"error", "warning", "note"}:
            raise ValueError(f"invalid SARIF level: {self.level}")
        if self.start_line < 1 or not self.rule_id.strip() or not self.artifact_uri.strip():
            raise ValueError("invalid SARIF finding metadata")


def export_sarif_2_1_0(
    findings: Sequence[SarifFinding],
    *,
    tool_name: str = "aegis-security-oracle",
    tool_version: str = "1.0.0",
) -> dict[str, object]:
    """Export findings to strict OASIS SARIF 2.1.0 JSON with GitHub primaryLocationLineHash."""
    rules_by_id: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []
    for finding in findings:
        finding.validate()
        normalized_uri = finding.artifact_uri.replace("\\", "/").lstrip("./")
        line_hash = primary_location_line_hash(finding.source_text, finding.start_line)
        csf_id, occ_id, fingerprint = deterministic_finding_ids(
            rule_id=finding.rule_id,
            artifact_uri=normalized_uri,
            start_line=finding.start_line,
            line_hash=line_hash,
        )
        if finding.rule_id not in rules_by_id:
            rule_obj: dict[str, object] = {
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": {"text": finding.rule_id},
                "defaultConfiguration": {"level": finding.level},
            }
            if finding.cwe:
                rule_obj["properties"] = {"tags": ["security", finding.cwe]}
            rules_by_id[finding.rule_id] = rule_obj

        results.append(
            {
                "ruleId": finding.rule_id,
                "level": finding.level,
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": normalized_uri},
                            "region": {"startLine": finding.start_line},
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": line_hash,
                    "aegis/findingId": csf_id,
                    "aegis/occurrenceId": occ_id,
                    "aegis/ruleFingerprint": fingerprint,
                },
                "properties": {
                    "csf_id": csf_id,
                    "occurrence_id": occ_id,
                    "verified": finding.verified,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_2_1_0,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": tool_version,
                        "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                    }
                },
                "results": results,
            }
        ],
    }


def export_audit_findings_sarif_2_1_0(
    findings: Sequence[AuditFindingRecord],
    *,
    workspace_root: Path | None = None,
    tool_name: str = "aegis-verified-audit-ledger",
    tool_version: str = "1.0.0",
) -> dict[str, object]:
    """Export strictly confirmed, non-stale AuditFindingRecord entries to SARIF 2.1.0."""
    from .audit_ledger import export_confirmed_audit_findings_to_sarif

    return export_confirmed_audit_findings_to_sarif(
        findings,
        workspace_root=workspace_root,
        tool_name=tool_name,
        tool_version=tool_version,
    )


__all__ = [
    "SARIF_SCHEMA_2_1_0",
    "SARIF_VERSION",
    "SarifFinding",
    "deterministic_finding_ids",
    "export_audit_findings_sarif_2_1_0",
    "export_sarif_2_1_0",
    "primary_location_line_hash",
]
