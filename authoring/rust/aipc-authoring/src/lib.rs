use aipc_authority::{
    AuthorityBudget, CharterDraft as RuntimeCharterDraft, CharterEnvelope, PrincipalIdentity,
    PrincipalKind,
};
use aipl_analyzer::{
    AnalysisReport, AuthorityLayer, LayeredRule, Obligation, ObligationKind, Predicate, RuleScope,
    SemanticChange, SemanticProgram, analyze, constitutional_counterexamples, semantic_diff,
    witnesses,
};
use aipl_ir::{Declaration, GOVERNANCE_IR_VERSION, GovernanceIr, sha256_digest};
use aipl_types::{
    AuthorityRef, Charter, Constitution, Effect, EvidenceKind, EvidenceRequirement, Policy,
    PolicyRule, SourceMap, SourcePosition, UnitValue,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub const AUTHORING_PROJECT_VERSION: &str = "aipc.authoring-project.v2";
pub const AUTHORING_BUNDLE_VERSION: &str = "aipc.authoring-bundle.v2";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConstitutionInvariant {
    pub id: String,
    pub effect: Effect,
    pub actions: Vec<String>,
    pub resources: Vec<String>,
    pub rationale: String,
    pub violation_response: String,
    pub proof_requirement: String,
    pub source_line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConstitutionForm {
    pub id: String,
    pub version: String,
    pub authority_id: String,
    pub charter_id: String,
    pub purpose: String,
    pub invariants: Vec<ConstitutionInvariant>,
    pub allowed_exceptions: Vec<String>,
    pub self_governance_rule: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalFormKind {
    Human,
    Workload,
    Service,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BudgetForm {
    pub id: String,
    pub count_limit: u64,
    pub window_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CharterForm {
    pub id: String,
    pub version: String,
    pub principal_id: String,
    pub principal_kind: PrincipalFormKind,
    pub provider: String,
    pub subject: String,
    pub owner_id: String,
    pub sponsor_id: String,
    pub purpose: String,
    pub capabilities: Vec<String>,
    pub prohibitions: Vec<String>,
    pub budgets: Vec<BudgetForm>,
    pub parent_charter_id: Option<String>,
    pub delegated_by: Option<String>,
    pub issued_at_epoch: i64,
    pub expires_at_epoch: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewDecision {
    Accept,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewRecord {
    pub actor_id: String,
    pub role: String,
    pub decision: ReviewDecision,
    pub comment: String,
    pub at_epoch: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AmendmentForm {
    pub id: String,
    pub base_version: String,
    pub target_version: String,
    pub rationale: String,
    pub changed_invariant_ids: Vec<String>,
    pub previous_invariants: Vec<ConstitutionInvariant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthoringWorkflow {
    pub author_id: String,
    pub submitted_at_epoch: i64,
    pub reviews: Vec<ReviewRecord>,
    pub approvals: Vec<ReviewRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthoringProject {
    pub schema_version: String,
    pub module: String,
    pub constitution: ConstitutionForm,
    pub charter: CharterForm,
    pub workflow: AuthoringWorkflow,
    pub amendment: Option<AmendmentForm>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceNavigationEntry {
    pub declaration_id: String,
    pub field: String,
    pub source_id: String,
    pub line: usize,
    pub column: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthoringLenses {
    pub author: Value,
    pub canonical: Value,
    pub proof: Value,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompiledAuthoringBundle {
    pub schema_version: &'static str,
    pub status: &'static str,
    pub semantic_hash: String,
    pub proof_hash: String,
    pub governance_ir: GovernanceIr,
    pub charter_envelope: CharterEnvelope,
    pub analysis: AnalysisReport,
    pub witnesses: Vec<aipl_analyzer::Witness>,
    pub counterexamples: Vec<aipl_analyzer::Counterexample>,
    pub amendment_diff: Vec<SemanticChange>,
    pub source_navigation: Vec<SourceNavigationEntry>,
    pub approval_trace: Vec<ReviewRecord>,
    pub lenses: AuthoringLenses,
}

#[derive(Debug, thiserror::Error)]
pub enum AuthoringError {
    #[error("AIPC-AUTHOR-E1601: project schema must be {AUTHORING_PROJECT_VERSION}")]
    Schema,
    #[error("AIPC-AUTHOR-E1602: required typed field is empty: {0}")]
    EmptyField(&'static str),
    #[error("AIPC-AUTHOR-E1603: at least one constitutional invariant is required")]
    MissingInvariant,
    #[error("AIPC-AUTHOR-E1604: duplicate identifier in {0}")]
    Duplicate(&'static str),
    #[error("AIPC-AUTHOR-E1605: Charter validity window is invalid")]
    InvalidValidity,
    #[error("AIPC-AUTHOR-E1606: independent accepted reviewer and approver are required")]
    ApprovalSeparation,
    #[error(
        "AIPC-AUTHOR-E1607: amendment fields are incomplete or do not match the Constitution versions"
    )]
    Amendment,
    #[error("AIPC-AUTHOR-E1608: Charter issue failed: {0}")]
    CharterIssue(String),
    #[error("AIPC-AUTHOR-E1609: proof serialization failed: {0}")]
    ProofSerialization(String),
}

pub fn compile(project: &AuthoringProject) -> Result<CompiledAuthoringBundle, AuthoringError> {
    validate(project)?;
    let authority = AuthorityRef {
        principal_id: project.constitution.authority_id.clone(),
        charter_id: Some(project.constitution.charter_id.clone()),
        delegation_chain: vec![project.constitution.id.clone()],
    };
    let evidence = evidence_requirements(&project.constitution);
    let policy_id = format!("{}.invariants", project.constitution.id);
    let constitution_map = source_map("author://constitution", 1);
    let charter_map = source_map("author://charter", 1);
    let rules: Vec<PolicyRule> = project
        .constitution
        .invariants
        .iter()
        .map(|item| PolicyRule {
            id: item.id.clone(),
            effect: item.effect,
            target: aipl_types::RuleTarget {
                actions: item.actions.clone(),
                resources: item.resources.clone(),
            },
            condition: None,
            requirements: vec![aipl_types::Requirement::Evidence {
                requirement: EvidenceRequirement {
                    kind: EvidenceKind::DecisionTrace,
                    required: true,
                    maximum_age_seconds: Some(300),
                    verifier_id: Some(project.constitution.authority_id.clone()),
                },
            }],
            reason: Some(item.rationale.clone()),
            tags: vec!["constitution".into(), "critical".into()],
            source_map: source_map("author://constitution", item.source_line),
        })
        .collect();
    let declarations = vec![
        Declaration::Constitution(Constitution {
            id: project.constitution.id.clone(),
            version: project.constitution.version.clone(),
            authority: authority.clone(),
            policy_ids: vec![policy_id.clone()],
            evidence: evidence.clone(),
            source_map: constitution_map,
        }),
        Declaration::Charter(Charter {
            id: project.charter.id.clone(),
            owner: authority.clone(),
            purpose: project.charter.purpose.clone(),
            allowed_actions: project.charter.capabilities.clone(),
            forbidden_actions: project.charter.prohibitions.clone(),
            budgets: project
                .charter
                .budgets
                .iter()
                .map(|item| UnitValue::Count(item.count_limit))
                .collect(),
            evidence: evidence.clone(),
            source_map: charter_map,
        }),
        Declaration::Policy(Policy {
            data_classes: Vec::new(),
            id: policy_id,
            version: project.constitution.version.clone(),
            default_effect: Effect::Forbid,
            authority: Some(authority),
            rules,
            evidence,
            source_map: source_map("author://constitution", 1),
        }),
    ];
    let governance_ir = GovernanceIr {
        schema_version: GOVERNANCE_IR_VERSION.into(),
        module: project.module.clone(),
        declarations,
        compatibility: None,
    };
    let semantic = semantic_program(project);
    let analysis = analyze(&semantic);
    let witness_bundle = witnesses(&semantic);
    let counterexample_bundle = constitutional_counterexamples(&semantic);
    let amendment_diff = project
        .amendment
        .as_ref()
        .map_or_else(Vec::new, |amendment| {
            semantic_diff(
                &semantic_program_with_invariants(project, &amendment.previous_invariants),
                &semantic,
            )
        });
    let charter_envelope =
        CharterEnvelope::issue(runtime_charter(project), &project.constitution.authority_id)
            .map_err(|error| AuthoringError::CharterIssue(error.to_string()))?;
    let approval_trace: Vec<ReviewRecord> = project
        .workflow
        .reviews
        .iter()
        .chain(&project.workflow.approvals)
        .cloned()
        .collect();
    let source_navigation = source_navigation(project);
    let proof_value = json!({
        "schemaVersion": "aipc.authoring-proof.v2",
        "semanticHash": governance_ir.semantic_hash(),
        "analysis": &analysis,
        "witnesses": &witness_bundle,
        "counterexamples": &counterexample_bundle,
        "amendmentDiff": &amendment_diff,
        "approvalTrace": &approval_trace
    });
    let proof_bytes = serde_json::to_vec(&proof_value)
        .map_err(|error| AuthoringError::ProofSerialization(error.to_string()))?;
    let canonical_value = serde_json::from_str(&governance_ir.canonical_json())
        .map_err(|error| AuthoringError::ProofSerialization(error.to_string()))?;
    let author_value = serde_json::to_value(project)
        .map_err(|error| AuthoringError::ProofSerialization(error.to_string()))?;
    Ok(CompiledAuthoringBundle {
        schema_version: AUTHORING_BUNDLE_VERSION,
        status: "compiled",
        semantic_hash: governance_ir.semantic_hash(),
        proof_hash: format!("sha256:{}", sha256_digest(&proof_bytes)),
        governance_ir,
        charter_envelope,
        analysis,
        witnesses: witness_bundle,
        counterexamples: counterexample_bundle,
        amendment_diff,
        source_navigation,
        approval_trace,
        lenses: AuthoringLenses {
            author: author_value,
            canonical: canonical_value,
            proof: proof_value,
        },
    })
}

fn validate(project: &AuthoringProject) -> Result<(), AuthoringError> {
    if project.schema_version != AUTHORING_PROJECT_VERSION {
        return Err(AuthoringError::Schema);
    }
    for (name, value) in [
        ("module", project.module.as_str()),
        ("constitution.id", project.constitution.id.as_str()),
        (
            "constitution.version",
            project.constitution.version.as_str(),
        ),
        (
            "constitution.authorityId",
            project.constitution.authority_id.as_str(),
        ),
        (
            "constitution.purpose",
            project.constitution.purpose.as_str(),
        ),
        (
            "constitution.selfGovernanceRule",
            project.constitution.self_governance_rule.as_str(),
        ),
        ("charter.id", project.charter.id.as_str()),
        ("charter.principalId", project.charter.principal_id.as_str()),
        ("charter.ownerId", project.charter.owner_id.as_str()),
        ("charter.sponsorId", project.charter.sponsor_id.as_str()),
        ("charter.purpose", project.charter.purpose.as_str()),
        ("workflow.authorId", project.workflow.author_id.as_str()),
    ] {
        if value.trim().is_empty() {
            return Err(AuthoringError::EmptyField(name));
        }
    }
    if project.constitution.invariants.is_empty() {
        return Err(AuthoringError::MissingInvariant);
    }
    unique(
        project
            .constitution
            .invariants
            .iter()
            .map(|item| item.id.as_str()),
        "constitution.invariants",
    )?;
    unique(
        project.charter.capabilities.iter().map(String::as_str),
        "charter.capabilities",
    )?;
    unique(
        project.charter.prohibitions.iter().map(String::as_str),
        "charter.prohibitions",
    )?;
    if project.charter.issued_at_epoch >= project.charter.expires_at_epoch {
        return Err(AuthoringError::InvalidValidity);
    }
    let reviewer = project.workflow.reviews.iter().find(|item| {
        item.decision == ReviewDecision::Accept
            && item.role == "reviewer"
            && item.actor_id != project.workflow.author_id
    });
    let approver = project.workflow.approvals.iter().find(|item| {
        item.decision == ReviewDecision::Accept
            && item.role == "approver"
            && item.actor_id != project.workflow.author_id
    });
    if reviewer.is_none()
        || approver.is_none()
        || reviewer.is_some_and(|review| {
            approver.is_some_and(|approval| approval.actor_id == review.actor_id)
        })
    {
        return Err(AuthoringError::ApprovalSeparation);
    }
    if let Some(amendment) = &project.amendment {
        if amendment.id.trim().is_empty()
            || amendment.rationale.trim().is_empty()
            || amendment.base_version == amendment.target_version
            || amendment.target_version != project.constitution.version
            || amendment.previous_invariants.is_empty()
        {
            return Err(AuthoringError::Amendment);
        }
    }
    Ok(())
}

fn unique<'a>(
    values: impl Iterator<Item = &'a str>,
    field: &'static str,
) -> Result<(), AuthoringError> {
    let mut seen = BTreeSet::new();
    if values
        .into_iter()
        .any(|value| value.trim().is_empty() || !seen.insert(value))
    {
        return Err(AuthoringError::Duplicate(field));
    }
    Ok(())
}

fn evidence_requirements(form: &ConstitutionForm) -> Vec<EvidenceRequirement> {
    let verifier = Some(form.authority_id.clone());
    vec![
        EvidenceRequirement {
            kind: EvidenceKind::ApprovalRecord,
            required: true,
            maximum_age_seconds: None,
            verifier_id: verifier.clone(),
        },
        EvidenceRequirement {
            kind: EvidenceKind::DecisionTrace,
            required: true,
            maximum_age_seconds: Some(300),
            verifier_id: verifier,
        },
    ]
}

fn source_map(source_id: &str, line: usize) -> SourceMap {
    SourceMap {
        source_id: source_id.into(),
        start: SourcePosition {
            offset: 0,
            line,
            column: 1,
        },
        end: SourcePosition {
            offset: 0,
            line,
            column: 120,
        },
    }
}

fn semantic_program(project: &AuthoringProject) -> SemanticProgram {
    semantic_program_with_invariants(project, &project.constitution.invariants)
}

fn semantic_program_with_invariants(
    project: &AuthoringProject,
    invariants: &[ConstitutionInvariant],
) -> SemanticProgram {
    let mut rules: Vec<LayeredRule> = invariants
        .iter()
        .map(|item| LayeredRule {
            id: item.id.clone(),
            layer: AuthorityLayer::Constitution,
            authority_id: project.constitution.authority_id.clone(),
            delegation_id: None,
            effect: item.effect,
            scope: RuleScope {
                actions: item.actions.clone(),
                resources: item.resources.clone(),
            },
            predicates: vec![Predicate::Always],
            obligations: vec![Obligation {
                id: item.proof_requirement.clone(),
                kind: ObligationKind::Evidence,
            }],
            // Constitutional invariants are timeless. Charter validity is applied only
            // to delegated authority below, so mutation probes cannot bypass the root.
            valid_from: None,
            valid_until: None,
            critical: true,
        })
        .collect();
    rules.extend(
        project
            .charter
            .capabilities
            .iter()
            .map(|action| LayeredRule {
                id: format!("charter_permit_{action}"),
                layer: AuthorityLayer::Charter,
                authority_id: project.charter.principal_id.clone(),
                delegation_id: project.charter.parent_charter_id.clone(),
                effect: Effect::Permit,
                scope: RuleScope {
                    actions: vec![action.clone()],
                    resources: vec!["*".into()],
                },
                predicates: vec![Predicate::ActorEquals {
                    actor: project.charter.principal_id.clone(),
                }],
                obligations: vec![Obligation {
                    id: "decision_trace".into(),
                    kind: ObligationKind::Audit,
                }],
                valid_from: Some(project.charter.issued_at_epoch),
                valid_until: Some(project.charter.expires_at_epoch),
                critical: true,
            }),
    );
    rules.extend(
        project
            .charter
            .prohibitions
            .iter()
            .map(|action| LayeredRule {
                id: format!("charter_forbid_{action}"),
                layer: AuthorityLayer::Charter,
                authority_id: project.charter.principal_id.clone(),
                delegation_id: project.charter.parent_charter_id.clone(),
                effect: Effect::Forbid,
                scope: RuleScope {
                    actions: vec![action.clone()],
                    resources: vec!["*".into()],
                },
                predicates: vec![Predicate::Always],
                obligations: vec![],
                valid_from: Some(project.charter.issued_at_epoch),
                valid_until: Some(project.charter.expires_at_epoch),
                critical: true,
            }),
    );
    SemanticProgram {
        schema_version: aipl_analyzer::ANALYSIS_PROTOCOL_VERSION.into(),
        rules,
        delegations: vec![],
        compensation_routes: vec![],
        redress_routes: vec![],
    }
}

fn runtime_charter(project: &AuthoringProject) -> RuntimeCharterDraft {
    RuntimeCharterDraft {
        id: project.charter.id.clone(),
        version: project.charter.version.clone(),
        principal: PrincipalIdentity {
            id: project.charter.principal_id.clone(),
            kind: match project.charter.principal_kind {
                PrincipalFormKind::Human => PrincipalKind::Human,
                PrincipalFormKind::Workload => PrincipalKind::Workload,
                PrincipalFormKind::Service => PrincipalKind::Service,
            },
            provider: project.charter.provider.clone(),
            subject: project.charter.subject.clone(),
            active: true,
        },
        owner_id: Some(project.charter.owner_id.clone()),
        sponsor_id: Some(project.charter.sponsor_id.clone()),
        purpose: Some(project.charter.purpose.clone()),
        capabilities: project.charter.capabilities.clone(),
        prohibitions: project.charter.prohibitions.clone(),
        budgets: project
            .charter
            .budgets
            .iter()
            .map(|item| AuthorityBudget {
                id: item.id.clone(),
                limit: UnitValue::Count(item.count_limit),
                window_seconds: item.window_seconds,
            })
            .collect(),
        parent_charter_id: project.charter.parent_charter_id.clone(),
        delegated_by: project.charter.delegated_by.clone(),
        issued_at_epoch: project.charter.issued_at_epoch,
        expires_at_epoch: project.charter.expires_at_epoch,
        attributes: Default::default(),
    }
}

fn source_navigation(project: &AuthoringProject) -> Vec<SourceNavigationEntry> {
    let mut entries = vec![
        SourceNavigationEntry {
            declaration_id: project.constitution.id.clone(),
            field: "purpose".into(),
            source_id: "author://constitution".into(),
            line: 1,
            column: 1,
        },
        SourceNavigationEntry {
            declaration_id: project.charter.id.clone(),
            field: "purpose".into(),
            source_id: "author://charter".into(),
            line: 1,
            column: 1,
        },
    ];
    entries.extend(
        project
            .constitution
            .invariants
            .iter()
            .map(|item| SourceNavigationEntry {
                declaration_id: item.id.clone(),
                field: "invariant".into(),
                source_id: "author://constitution".into(),
                line: item.source_line,
                column: 1,
            }),
    );
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project() -> AuthoringProject {
        serde_json::from_str(include_str!(
            "../../../../examples/v2/e16/reference-authoring-project.json"
        ))
        .unwrap()
    }

    #[test]
    fn approved_project_compiles_all_three_lenses_and_proof_artifacts() {
        let bundle = compile(&project()).unwrap();
        assert_eq!(bundle.status, "compiled");
        assert!(bundle.semantic_hash.starts_with("sha256:"));
        assert!(bundle.proof_hash.starts_with("sha256:"));
        assert_eq!(bundle.governance_ir.declarations.len(), 3);
        assert!(!bundle.witnesses.is_empty());
        assert!(
            bundle
                .counterexamples
                .iter()
                .all(|item| item.invariant_held)
        );
        assert!(!bundle.amendment_diff.is_empty());
        assert_eq!(bundle.approval_trace.len(), 2);
        assert_eq!(bundle.charter_envelope.draft.id, "e16-reference-charter");
    }

    #[test]
    fn author_cannot_self_review_or_self_approve() {
        let mut input = project();
        input.workflow.reviews[0].actor_id = input.workflow.author_id.clone();
        assert!(matches!(
            compile(&input),
            Err(AuthoringError::ApprovalSeparation)
        ));
    }

    #[test]
    fn missing_typed_owner_is_rejected_before_node_registration() {
        let mut input = project();
        input.charter.owner_id.clear();
        assert!(matches!(
            compile(&input),
            Err(AuthoringError::EmptyField("charter.ownerId"))
        ));
    }
}
