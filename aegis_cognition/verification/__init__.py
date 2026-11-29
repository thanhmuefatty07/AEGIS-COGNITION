"""Integrated AESE verification capability.

This package is deliberately a control-plane façade.  It owns versioned
contracts, session state, planning and assessment, while execution remains
bound to the existing Lab authority.
"""

from .attack_metrics import AllowlistedAttackMetrics, AttackMetricSample, MetricLeakViolationError
from .audit_gate import (
    AdversarialAuditGate,
    AdversarialAuditReceipt,
    AuditVote,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    make_author_commitment,
)
from .boundary_gate import (
    ALLOWED_STAGING_EVIDENCE_KINDS,
    FORBIDDEN_MOCK_EVIDENCE_KINDS,
    BoundaryGateReceipt,
    StagingEvidenceItem,
    evaluate_boundary_gate,
)
from .contracts import (
    ArtifactReference,
    ContractValidationError,
    DevelopmentVerificationSession,
    ExecutionReceipt,
    OracleGateBundle,
    ProjectProfile,
    TestChangeProposal,
    TestDescriptor,
    VerificationAssessment,
    VerificationEvent,
    VerificationPlan,
    VerificationRequirement,
    canonical_hash,
)
from .cost_budget import BudgetExceededError, CostBudgetController, CostSchedule, UsageTelemetry
from .coverage_ledger import (
    CoverageClosureReceipt,
    DeterministicCoverageLedger,
    DiffBranchCoverage,
    canonical_ledger_key,
)
from .execution import LocalVerificationCommand, build_local_verification_commands, run_local_verification_command
from .facade import AgentImplementationPacket, VerificationFacade
from .fuzz_smt_gate import (
    FormalSmtReceipt,
    FuzzSanitizerReceipt,
    FuzzSmtGateReceipt,
    PropertyOracleReceipt,
    classify_high_risk_traits,
    evaluate_fuzz_smt_gate,
    run_property_oracle,
)
from .mutation_gate import (
    AntiToyFinding,
    MutantOutcome,
    MutationGateReceipt,
    RedGreenEvidence,
    evaluate_mutation_gate,
    scan_anti_toy_violations,
)
from .same_fix import CandidateFindingFix, SameFixCluster, bisect_failing_paths, deduplicate_same_fix
from .sarif_export import SarifFinding, export_sarif_2_1_0, primary_location_line_hash
from .session import SessionState, VerificationSessionError
from .surface_router import SkillRoutingCandidate, SurfaceRoutingPlan, SurfaceSkillRouter

__all__ = [
    "ALLOWED_STAGING_EVIDENCE_KINDS",
    "FORBIDDEN_MOCK_EVIDENCE_KINDS",
    "AdversarialAuditGate",
    "AdversarialAuditReceipt",
    "AgentImplementationPacket",
    "AllowlistedAttackMetrics",
    "AntiToyFinding",
    "ArtifactReference",
    "AttackMetricSample",
    "AuditVote",
    "BoundaryGateReceipt",
    "BudgetExceededError",
    "CandidateFindingFix",
    "ContractValidationError",
    "CostBudgetController",
    "CostSchedule",
    "CoverageClosureReceipt",
    "DeterministicCoverageLedger",
    "DevelopmentVerificationSession",
    "DiffBranchCoverage",
    "ExecutionReceipt",
    "FormalSmtReceipt",
    "FuzzSanitizerReceipt",
    "FuzzSmtGateReceipt",
    "LocalVerificationCommand",
    "MetricLeakViolationError",
    "MutantOutcome",
    "MutationGateReceipt",
    "OracleGateBundle",
    "ProjectProfile",
    "PropertyOracleReceipt",
    "RedGreenEvidence",
    "SameFixCluster",
    "SarifFinding",
    "SessionState",
    "SkillRoutingCandidate",
    "StagingEvidenceItem",
    "SurfaceRoutingPlan",
    "SurfaceSkillRouter",
    "TestChangeProposal",
    "TestDescriptor",
    "UsageTelemetry",
    "VerificationAssessment",
    "VerificationEvent",
    "VerificationFacade",
    "VerificationPlan",
    "VerificationRequirement",
    "VerificationSessionError",
    "bisect_failing_paths",
    "build_local_verification_commands",
    "canonical_hash",
    "canonical_ledger_key",
    "classify_high_risk_traits",
    "deduplicate_same_fix",
    "ed25519_public_key",
    "ed25519_sign",
    "ed25519_verify",
    "evaluate_boundary_gate",
    "evaluate_fuzz_smt_gate",
    "evaluate_mutation_gate",
    "export_sarif_2_1_0",
    "make_author_commitment",
    "primary_location_line_hash",
    "run_local_verification_command",
    "run_property_oracle",
    "scan_anti_toy_violations",
]
