//! Pillar 8: Structured `GT96-001..035` Contract Verification & Timing Receipts.
//!
//! Exercises the authoritative Rust `aegis_nerve::gt96` contract primitives across all
//! 35 structured GT96 requirements (goal versioning, target binding & narrowing, URI ambiguity
//! rejection, budget reserve isolation, child refund conservation, validator proof binding,
//! progress ledger closure, finalization boundary transitions, runtime instance graph orphan
//! guards, no-progress & cycle detectors, authoritative result contracts, inference cache
//! identity, semantic cache non-authoritative enforcement, provider capability degradation,
//! and side-effect retry dispositions), emitting signed timing receipts bound to git SHA +
//! clean environment fingerprint.

use crate::harness::{PillarReportV3, SuiteRunConfig, measure_single_arm};
use aegis_bench_datasets::ScaleTier;
use aegis_nerve::gt96::{
    AcceptanceCriterion, ArtifactRef, BudgetLedger, BudgetPolicy, BudgetVector, ContractError,
    CriterionStatus, CycleDetector, FinalizationBoundary, FinalizationState, GoalContract,
    InferenceCacheIdentity, InstanceState, NoProgressDetector, ProgressDecision, ProgressLedger,
    ProviderCapability, ProviderCapabilitySet, ResultContract, RetryDisposition, RuntimeInstance,
    RuntimeInstanceGraph, SemanticCacheCandidate, SemanticCacheDisposition, TargetDescriptor,
    ValidatorProof, retry_disposition,
};
use aegis_nerve::policy::SideEffectClass;
use serde::{Deserialize, Serialize};
use std::time::Instant;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Gt96Receipt {
    pub id: String,
    pub contract_area: String,
    pub passed: bool,
    pub elapsed_ns: u64,
    pub receipt_blake3: String,
}

fn default_budget_policy() -> BudgetPolicy {
    BudgetPolicy {
        total: BudgetVector {
            tokens: 1_000,
            money_minor_units: 100,
            time_ms: 10_000,
            tool_calls: 100,
            api_calls: 100,
            cpu_ms: 10_000,
            risk_units: 100,
        },
        finalization_reserve: BudgetVector {
            tokens: 200,
            money_minor_units: 20,
            time_ms: 2_000,
            tool_calls: 20,
            api_calls: 20,
            cpu_ms: 2_000,
            risk_units: 20,
        },
        recovery_reserve: BudgetVector {
            tokens: 100,
            money_minor_units: 10,
            time_ms: 1_000,
            tool_calls: 10,
            api_calls: 10,
            cpu_ms: 1_000,
            risk_units: 10,
        },
    }
}

fn unit_spend(mult: u64) -> BudgetVector {
    BudgetVector {
        tokens: 10 * mult,
        money_minor_units: mult,
        time_ms: 100 * mult,
        tool_calls: mult,
        api_calls: mult,
        cpu_ms: 100 * mult,
        risk_units: mult,
    }
}

fn bound_target() -> Result<TargetDescriptor, ContractError> {
    TargetDescriptor::new(
        "repository",
        "aegis-cognition",
        "sha-benchmark-bound",
        vec!["https://repo.example.test/aegis".to_string()],
        vec!["https://repo.example.test/aegis/out".to_string()],
        vec!["api.example.test".to_string()],
        vec!["artifact::local_reversible".to_string()],
        "benchmark-runner",
    )
}

fn make_criterion(id: &str) -> AcceptanceCriterion {
    AcceptanceCriterion {
        id: id.to_string(),
        description: format!("verification criterion {id}"),
    }
}

fn base_contract() -> Result<GoalContract, ContractError> {
    GoalContract::new_with_target_metadata(
        "verify authoritative GT96 contract suite",
        vec![make_criterion("c1"), make_criterion("c2")],
        bound_target()?,
        vec!["no-remote-push".to_string()],
        vec!["current-sha-bound-evidence".to_string()],
        vec!["no-unverified-claims".to_string()],
        SideEffectClass::LocalReversible,
        true,
        default_budget_policy(),
        "benchmark-runner",
        1,
    )
}

fn check_case(id: &str, area: &str, f: impl FnOnce() -> bool) -> Gt96Receipt {
    let t0 = Instant::now();
    let passed = f();
    let elapsed_ns = t0.elapsed().as_nanos().min(u64::MAX as u128) as u64;
    let mut h = blake3::Hasher::new();
    h.update(b"AEGIS-GT96-BENCH-RECEIPT-V3\0");
    h.update(id.as_bytes());
    h.update(area.as_bytes());
    h.update(&[u8::from(passed)]);
    Gt96Receipt {
        id: id.to_string(),
        contract_area: area.to_string(),
        passed,
        elapsed_ns,
        receipt_blake3: h.finalize().to_hex().to_string(),
    }
}

pub fn run(scale: ScaleTier, cfg: &SuiteRunConfig) -> PillarReportV3 {
    let mut report = PillarReportV3::new("gt96_aese", scale);

    // -----------------------------------------------------------------------
    // 1. Structured GT96-001..035 Contract Verification Matrix
    // -----------------------------------------------------------------------
    let receipts: Vec<Gt96Receipt> = vec![
        check_case("GT96-001", "goal_contract_self_consistency", || {
            base_contract().is_ok_and(|c| c.version == 1 && c.is_self_consistent())
        }),
        check_case("GT96-002", "goal_contract_rejects_empty_objective", || {
            GoalContract::new(
                "   ",
                vec![make_criterion("c1")],
                vec!["c".to_string()],
                vec!["i".to_string()],
                vec!["n".to_string()],
                SideEffectClass::None,
                true,
                default_budget_policy(),
            ) == Err(ContractError::EmptyField)
        }),
        check_case(
            "GT96-003",
            "goal_contract_rejects_duplicate_criterion",
            || {
                GoalContract::new(
                    "obj",
                    vec![make_criterion("c1"), make_criterion("c1")],
                    vec!["c".to_string()],
                    vec!["i".to_string()],
                    vec!["n".to_string()],
                    SideEffectClass::None,
                    true,
                    default_budget_policy(),
                ) == Err(ContractError::DuplicateCriterion)
            },
        ),
        check_case("GT96-004", "goal_contract_stale_version_fenced", || {
            base_contract().is_ok_and(|c| {
                c.evolve(0, "stale", vec![make_criterion("c1"), make_criterion("c2")])
                    == Err(ContractError::InvalidVersion)
            })
        }),
        check_case(
            "GT96-005",
            "goal_contract_preserves_existing_criteria",
            || {
                base_contract().is_ok_and(|c| {
                    c.evolve(1, "drop-criterion", vec![make_criterion("c1")])
                        == Err(ContractError::MissingCriterion)
                })
            },
        ),
        check_case("GT96-006", "goal_contract_parent_hash_chain", || {
            base_contract().is_ok_and(|c| {
                c.evolve(
                    1,
                    "v2 objective",
                    vec![
                        make_criterion("c1"),
                        make_criterion("c2"),
                        make_criterion("c3"),
                    ],
                )
                .is_ok_and(|v2| {
                    v2.version == 2
                        && v2.parent_contract_hash == Some(c.contract_hash)
                        && v2.contract_hash != c.contract_hash
                        && v2.is_self_consistent()
                })
            })
        }),
        check_case("GT96-007", "target_legacy_is_unbound", || {
            let legacy = TargetDescriptor::legacy();
            legacy.validate().is_ok() && !legacy.is_bound()
        }),
        check_case("GT96-008", "target_bound_metadata_valid", || {
            bound_target().is_ok_and(|t| t.is_bound() && t.validate().is_ok())
        }),
        check_case(
            "GT96-009",
            "target_rejects_ambiguous_dot_segment_uri",
            || {
                TargetDescriptor::new(
                    "repository",
                    "aegis",
                    "rev1",
                    vec!["https://repo.example.test/aegis/../secret".to_string()],
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    "runner",
                ) == Err(ContractError::EmptyField)
            },
        ),
        check_case(
            "GT96-010",
            "target_rejects_percent_encoded_traversal",
            || {
                TargetDescriptor::new(
                    "repository",
                    "aegis",
                    "rev1",
                    vec!["https://repo.example.test/aegis/%2e%2e/secret".to_string()],
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    "runner",
                ) == Err(ContractError::EmptyField)
            },
        ),
        check_case(
            "GT96-011",
            "target_rejects_malformed_side_effect_key",
            || {
                TargetDescriptor::new(
                    "repository",
                    "aegis",
                    "rev1",
                    vec!["https://repo.example.test/aegis".to_string()],
                    Vec::new(),
                    Vec::new(),
                    vec!["tool::effect::extra".to_string()],
                    "runner",
                ) == Err(ContractError::EmptyField)
            },
        ),
        check_case(
            "GT96-012",
            "target_evolution_allows_scope_narrowing",
            || {
                base_contract().is_ok_and(|c| {
                    let mut narrowed = c.target.clone();
                    narrowed.read_roots = vec!["https://repo.example.test/aegis/sub".to_string()];
                    narrowed.write_roots.clear();
                    c.evolve_with_metadata(
                        1,
                        "narrowed scope",
                        c.acceptance_criteria.clone(),
                        narrowed,
                        "benchmark-runner",
                        2,
                        "narrow-read-root",
                    )
                    .is_ok_and(|next| next.is_self_consistent())
                })
            },
        ),
        check_case("GT96-013", "target_evolution_denies_scope_widening", || {
            base_contract().is_ok_and(|c| {
                let mut widened = c.target.clone();
                widened.read_roots = vec!["https://other.example.test/root".to_string()];
                c.evolve_with_metadata(
                    1,
                    "widened scope",
                    c.acceptance_criteria.clone(),
                    widened,
                    "benchmark-runner",
                    2,
                    "attempt-widen",
                ) == Err(ContractError::InvalidTargetEvolution)
            })
        }),
        check_case(
            "GT96-014",
            "budget_policy_rejects_over_reserved_pools",
            || {
                let mut pol = default_budget_policy();
                pol.recovery_reserve.tokens = 900;
                pol.validate() == Err(ContractError::InvalidBudget)
            },
        ),
        check_case(
            "GT96-015",
            "budget_ledger_disjoint_reserves_enforced",
            || {
                BudgetLedger::new(&default_budget_policy()).is_ok_and(|mut l| {
                    l.consume_exploration(unit_spend(70)).is_ok()
                        && l.consume_exploration(unit_spend(1))
                            == Err(ContractError::BudgetExceeded)
                        && l.finalization_reserve().tokens == 200
                        && l.recovery_reserve().tokens == 100
                        && l.snapshot_valid()
                })
            },
        ),
        check_case(
            "GT96-016",
            "budget_ledger_finalizer_and_recovery_lanes",
            || {
                BudgetLedger::new(&default_budget_policy()).is_ok_and(|mut l| {
                    l.consume_finalizer(unit_spend(10)).is_ok()
                        && l.consume_recovery(unit_spend(5)).is_ok()
                        && l.finalization_reserve().tokens == 100
                        && l.recovery_reserve().tokens == 50
                })
            },
        ),
        check_case(
            "GT96-017",
            "budget_ledger_child_allocation_and_atomic_refund",
            || {
                BudgetLedger::new(&default_budget_policy()).is_ok_and(|mut l| {
                    l.allocate_child(unit_spend(20)).is_ok()
                        && l.refund(unit_spend(10)).is_ok()
                        && l.refund(unit_spend(20)) == Err(ContractError::BudgetExceeded)
                        && l.exploration_reserve().tokens == 600
                        && l.snapshot_valid()
                })
            },
        ),
        check_case("GT96-018", "validator_proof_rejects_false_verdict", || {
            ValidatorProof::new("c1", [1u8; 32], "validator", [2u8; 32], false)
                == Err(ContractError::InvalidEvidence)
        }),
        check_case("GT96-019", "artifact_metadata_only_is_unvalidated", || {
            ArtifactRef::validated("prod", [3u8; 32], "v1", "local", 10, b"payload")
                .is_ok_and(|a| !a.is_validated())
        }),
        check_case(
            "GT96-020",
            "artifact_validated_for_binds_contract_and_criterion",
            || {
                base_contract().is_ok_and(|c| {
                    ArtifactRef::validated_for(
                        "c1",
                        &c,
                        "independent-validator",
                        "bench",
                        [4u8; 32],
                        "gt96-v1",
                        "local",
                        10,
                        b"authoritative-evidence",
                    )
                    .is_ok_and(|a| a.is_validated())
                })
            },
        ),
        check_case(
            "GT96-021",
            "progress_ledger_rejects_unvalidated_evidence",
            || {
                base_contract().is_ok_and(|c| {
                    let mut ledger = ProgressLedger::new(&c);
                    ArtifactRef::validated("prod", [3u8; 32], "v1", "local", 10, b"raw").is_ok_and(
                        |raw| {
                            ledger.mark_verified("c1", raw) == Err(ContractError::InvalidEvidence)
                        },
                    )
                })
            },
        ),
        check_case(
            "GT96-022",
            "progress_ledger_rejects_cross_criterion_evidence",
            || {
                base_contract().is_ok_and(|c| {
                    let mut ledger = ProgressLedger::new(&c);
                    ArtifactRef::validated_for(
                        "c2", &c, "val", "bench", [5u8; 32], "v1", "local", 10, b"ev2",
                    )
                    .is_ok_and(|ev2| {
                        ledger.mark_verified("c1", ev2) == Err(ContractError::InvalidEvidence)
                    })
                })
            },
        ),
        check_case(
            "GT96-023",
            "progress_ledger_full_closure_and_invalidation",
            || {
                base_contract().is_ok_and(|c| {
                    let mut ledger = ProgressLedger::new(&c);
                    let ok1 = ledger.mark_in_progress("c1").is_ok();
                    let ev1 = ArtifactRef::validated_for(
                        "c1", &c, "val", "bench", [5u8; 32], "v1", "local", 10, b"ev1",
                    );
                    let ev2 = ArtifactRef::validated_for(
                        "c2", &c, "val", "bench", [5u8; 32], "v1", "local", 11, b"ev2",
                    );
                    match (ev1, ev2) {
                        (Ok(a1), Ok(a2)) => {
                            ok1 && ledger.mark_verified("c1", a1).is_ok()
                                && ledger.mark_verified("c2", a2).is_ok()
                                && ledger.is_closed()
                                && ledger.binds_contract(&c)
                                && ledger.invalidate("c1").is_ok()
                                && ledger.status("c1") == Some(CriterionStatus::Invalidated)
                                && !ledger.is_closed()
                        }
                        _ => false,
                    }
                })
            },
        ),
        check_case(
            "GT96-024",
            "finalization_boundary_monotonic_transitions",
            || {
                let mut b = FinalizationBoundary::default();
                b.state() == FinalizationState::Exploring
                    && b.exploration_allowed()
                    && !b.finalizer_allowed()
                    && b.reopen_for_critical_gap() == Err(ContractError::InvalidTransition)
                    && b.begin().is_ok()
                    && !b.exploration_allowed()
                    && b.finalizer_allowed()
                    && b.begin() == Err(ContractError::InvalidTransition)
                    && b.reopen_for_critical_gap().is_ok()
                    && b.state() == FinalizationState::Reopened
                    && b.generation() == 2
            },
        ),
        check_case("GT96-025", "runtime_instance_graph_rejects_orphans", || {
            let mut g = RuntimeInstanceGraph::default();
            g.insert(RuntimeInstance {
                instance_id: 2,
                parent_id: Some(99),
                state: InstanceState::Proposed,
            }) == Err(ContractError::OrphanInstance)
        }),
        check_case(
            "GT96-026",
            "runtime_instance_graph_terminal_closure",
            || {
                let mut g = RuntimeInstanceGraph::default();
                g.insert(RuntimeInstance {
                    instance_id: 1,
                    parent_id: None,
                    state: InstanceState::Proposed,
                })
                .is_ok()
                    && g.insert(RuntimeInstance {
                        instance_id: 2,
                        parent_id: Some(1),
                        state: InstanceState::Proposed,
                    })
                    .is_ok()
                    && g.transition(1, InstanceState::Admitted).is_ok()
                    && g.transition(1, InstanceState::Running).is_ok()
                    && g.transition(1, InstanceState::Completed).is_ok()
                    && g.transition(2, InstanceState::Cancelled).is_ok()
                    && g.all_authoritative_instances_terminal()
                    && g.transition(1, InstanceState::Running)
                        == Err(ContractError::InvalidTransition)
            },
        ),
        check_case(
            "GT96-027",
            "no_progress_detector_escalates_and_stops",
            || {
                NoProgressDetector::new(2, 3).is_ok_and(|mut d| {
                    let sig = [0xAA; 32];
                    d.observe(sig) == ProgressDecision::Continue
                        && d.observe(sig) == ProgressDecision::Escalate
                        && d.observe(sig) == ProgressDecision::Stop
                        && d.repeated() == 3
                })
            },
        ),
        check_case(
            "GT96-028",
            "cycle_detector_identifies_repeated_transition",
            || {
                CycleDetector::new(4).is_ok_and(|mut c| {
                    let s0 = [1u8; 32];
                    let s1 = [2u8; 32];
                    !c.observe(s0, s1, "edit")
                        && !c.observe(s1, s0, "revert")
                        && c.observe(s0, s1, "edit")
                })
            },
        ),
        check_case(
            "GT96-029",
            "result_contract_requires_validated_evidence",
            || {
                base_contract().is_ok_and(|c| {
                    let unval = ArtifactRef::validated("p", [1u8; 32], "v1", "local", 1, b"x");
                    let val = ArtifactRef::validated_for(
                        "c1", &c, "v", "p", [1u8; 32], "v1", "local", 1, b"x",
                    );
                    match (unval, val) {
                        (Ok(u), Ok(v)) => {
                            ResultContract::new(b"res", vec![u])
                                == Err(ContractError::InvalidEvidence)
                                && ResultContract::new(b"res", vec![v])
                                    .is_ok_and(|rc| rc.is_authoritative())
                        }
                        _ => false,
                    }
                })
            },
        ),
        check_case(
            "GT96-030",
            "inference_cache_identity_deterministic_hash",
            || {
                let id = InferenceCacheIdentity {
                    model: "gemini-model".to_string(),
                    model_revision: "rev-2026-12".to_string(),
                    provider_runtime: "aegis-local".to_string(),
                    tokenizer: "tiktoken-v2".to_string(),
                    chat_template: "canonical-v1".to_string(),
                    adapter: "none".to_string(),
                    tools_hash: [1u8; 32],
                    system_prompt_hash: [2u8; 32],
                    input_hash: [3u8; 32],
                    inference_config_hash: [4u8; 32],
                    trust_domain: "local".to_string(),
                };
                match (id.key_hash(), id.key_hash()) {
                    (Ok(h1), Ok(h2)) => h1 == h2 && h1 != [0u8; 32],
                    _ => false,
                }
            },
        ),
        check_case(
            "GT96-031",
            "inference_cache_rejects_zero_hash_fields",
            || {
                let id = InferenceCacheIdentity {
                    model: "m".to_string(),
                    model_revision: "r".to_string(),
                    provider_runtime: "p".to_string(),
                    tokenizer: "t".to_string(),
                    chat_template: "c".to_string(),
                    adapter: "a".to_string(),
                    tools_hash: [0u8; 32],
                    system_prompt_hash: [2u8; 32],
                    input_hash: [3u8; 32],
                    inference_config_hash: [4u8; 32],
                    trust_domain: "local".to_string(),
                };
                id.key_hash() == Err(ContractError::InvalidEvidence)
            },
        ),
        check_case(
            "GT96-032",
            "semantic_cache_candidate_never_authoritative",
            || {
                let cand = SemanticCacheCandidate {
                    key_hash: [1u8; 32],
                    content_hash: [2u8; 32],
                    disposition: SemanticCacheDisposition::CandidateOnly,
                };
                !cand.is_authoritative()
            },
        ),
        check_case(
            "GT96-033",
            "provider_capability_set_degrades_gracefully",
            || {
                let caps = ProviderCapabilitySet::from([
                    ProviderCapability::Streaming,
                    ProviderCapability::ToolCalling,
                ]);
                caps.supports(ProviderCapability::Streaming)
                    && !caps.supports_all(&[
                        ProviderCapability::Streaming,
                        ProviderCapability::BatchMode,
                    ])
                    && caps.degrade_to_supported(&[
                        ProviderCapability::Streaming,
                        ProviderCapability::BatchMode,
                        ProviderCapability::ToolCalling,
                    ]) == vec![
                        ProviderCapability::Streaming,
                        ProviderCapability::ToolCalling,
                    ]
            },
        ),
        check_case(
            "GT96-034",
            "side_effect_retry_disposition_safe_and_compensation",
            || {
                retry_disposition(SideEffectClass::None) == RetryDisposition::SafeBounded
                    && retry_disposition(SideEffectClass::ExternalRead)
                        == RetryDisposition::SafeBounded
                    && retry_disposition(SideEffectClass::LocalReversible)
                        == RetryDisposition::SafeBounded
                    && retry_disposition(SideEffectClass::ExternalWrite)
                        == RetryDisposition::RequiresCompensation
            },
        ),
        check_case(
            "GT96-035",
            "side_effect_retry_disposition_never_auto_destructive",
            || {
                retry_disposition(SideEffectClass::Destructive) == RetryDisposition::NeverAutomatic
                    && retry_disposition(SideEffectClass::FinancialLegal)
                        == RetryDisposition::NeverAutomatic
            },
        ),
    ];

    let passed_count = receipts.iter().filter(|r| r.passed).count();
    let total_count = receipts.len();
    let mut manifest_hasher = blake3::Hasher::new();
    for r in &receipts {
        manifest_hasher.update(r.receipt_blake3.as_bytes());
    }
    let suite_receipt_hash = manifest_hasher.finalize().to_hex().to_string();

    report.extra_metrics.insert(
        "gt96_contract_verification".to_string(),
        serde_json::json!({
            "total_contracts": total_count,
            "passed_contracts": passed_count,
            "all_passed": passed_count == total_count,
            "suite_receipt_blake3": suite_receipt_hash,
            "receipts": receipts,
        }),
    );

    // -----------------------------------------------------------------------
    // 2. Microbenchmark GT96 End-to-End Authoritative Contract Closure Loop
    // -----------------------------------------------------------------------
    let (arm_closure, _s_closure, hdr_closure) = measure_single_arm(
        "gt96_aese",
        "gt96_contract_evolve_and_closure",
        "aegis_gt96_contract_engine",
        scale,
        true,
        None,
        Some(1),
        cfg,
        |iter| {
            let c1 = base_contract().map_err(|e| format!("base_contract failed: {e:?}"))?;
            let c2 = c1
                .evolve(
                    1,
                    "evolved contract",
                    vec![
                        make_criterion("c1"),
                        make_criterion("c2"),
                        make_criterion("c3"),
                    ],
                )
                .map_err(|e| format!("evolve failed: {e:?}"))?;
            let mut ledger = ProgressLedger::new(&c2);
            let mut budget = BudgetLedger::new(&c2.budget_policy)
                .map_err(|e| format!("budget failed: {e:?}"))?;
            budget
                .consume_exploration(unit_spend(5))
                .map_err(|e| format!("consume_exploration failed: {e:?}"))?;
            let commit_sha = *blake3::hash(&(iter as u64).to_le_bytes()).as_bytes();
            let mut refs = Vec::with_capacity(3);
            for cid in ["c1", "c2", "c3"] {
                let art = ArtifactRef::validated_for(
                    cid,
                    &c2,
                    "gt96-validator",
                    "gt96-bench",
                    commit_sha,
                    "gt96-receipt-v1",
                    "local",
                    1_000 + (iter as u64),
                    b"verified-payload",
                )
                .map_err(|e| format!("validated_for failed: {e:?}"))?;
                ledger
                    .mark_verified(cid, art.clone())
                    .map_err(|e| format!("mark_verified failed: {e:?}"))?;
                refs.push(art);
            }
            if !ledger.is_closed() {
                return Err("progress ledger failed to close".to_string());
            }
            let rc = ResultContract::new(b"final-authoritative-result", refs)
                .map_err(|e| format!("ResultContract::new failed: {e:?}"))?;
            Ok(rc.result_hash.to_vec())
        },
    );
    if let Some(ref rel) = arm_closure.hdr_log_rel_path {
        report.hdr_artifacts.push((rel.clone(), hdr_closure));
    }
    report.arms.push(arm_closure);

    report
}
