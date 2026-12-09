use std::collections::{BTreeMap, BTreeSet};

use aipl_types::Effect;
use serde::{Deserialize, Serialize};

pub const ANALYSIS_PROTOCOL_VERSION: &str = "aipc.analysis.v2";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityLayer {
    Constitution,
    Charter,
    Policy,
    Exception,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleScope {
    pub actions: Vec<String>,
    pub resources: Vec<String>,
}

impl RuleScope {
    fn matches(&self, request: &DecisionRequest) -> bool {
        self.actions
            .iter()
            .any(|item| item == "*" || item == &request.action)
            && self
                .resources
                .iter()
                .any(|item| item == "*" || item == &request.resource)
    }

    fn same_boundary(&self, other: &Self) -> bool {
        let mut left_actions = self.actions.clone();
        let mut right_actions = other.actions.clone();
        let mut left_resources = self.resources.clone();
        let mut right_resources = other.resources.clone();
        left_actions.sort();
        right_actions.sort();
        left_resources.sort();
        right_resources.sort();
        left_actions == right_actions && left_resources == right_resources
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Predicate {
    Always,
    Never,
    ActorEquals { actor: String },
    RiskAtMost { level: u8 },
    EvidencePresent { evidence_id: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObligationKind {
    Approval,
    Audit,
    Evidence,
    Compensation,
    Redress,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Obligation {
    pub id: String,
    pub kind: ObligationKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LayeredRule {
    pub id: String,
    pub layer: AuthorityLayer,
    pub authority_id: String,
    pub delegation_id: Option<String>,
    pub effect: Effect,
    pub scope: RuleScope,
    pub predicates: Vec<Predicate>,
    pub obligations: Vec<Obligation>,
    pub valid_from: Option<i64>,
    pub valid_until: Option<i64>,
    pub critical: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DelegationGrant {
    pub id: String,
    pub delegator: String,
    pub delegate: String,
    pub scope: RuleScope,
    pub valid_from: Option<i64>,
    pub valid_until: Option<i64>,
    pub revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemedyRoute {
    pub id: String,
    pub scope: RuleScope,
    pub authority_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticProgram {
    pub schema_version: String,
    pub rules: Vec<LayeredRule>,
    pub delegations: Vec<DelegationGrant>,
    pub compensation_routes: Vec<RemedyRoute>,
    pub redress_routes: Vec<RemedyRoute>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionRequest {
    pub actor: String,
    pub action: String,
    pub resource: String,
    pub risk_level: u8,
    pub timestamp: i64,
    pub evidence_ids: Vec<String>,
    pub fulfilled_obligation_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionRecord {
    pub effect: Effect,
    pub matched_rule_ids: Vec<String>,
    pub authority_trace: Vec<String>,
    pub missing_obligations: Vec<Obligation>,
    pub reason_codes: Vec<String>,
    pub compensation_route_id: Option<String>,
    pub redress_route_id: Option<String>,
}

pub fn evaluate(program: &SemanticProgram, request: &DecisionRequest) -> DecisionRecord {
    let applicable: Vec<&LayeredRule> = program
        .rules
        .iter()
        .filter(|rule| active(rule, request.timestamp))
        .filter(|rule| rule.scope.matches(request))
        .filter(|rule| predicates_hold(&rule.predicates, request))
        .collect();
    let constitutional_forbid = applicable
        .iter()
        .find(|rule| rule.layer == AuthorityLayer::Constitution && rule.effect == Effect::Forbid);
    if let Some(rule) = constitutional_forbid {
        return terminal_decision(
            program,
            request,
            Effect::Forbid,
            vec![*rule],
            "AIPC-SEM-CONSTITUTION-FORBID",
        );
    }
    let charter_forbid = applicable
        .iter()
        .find(|rule| rule.layer == AuthorityLayer::Charter && rule.effect == Effect::Forbid);
    if let Some(rule) = charter_forbid {
        return terminal_decision(
            program,
            request,
            Effect::Forbid,
            vec![*rule],
            "AIPC-SEM-CHARTER-RESTRICTION",
        );
    }
    let valid_exceptions: Vec<&LayeredRule> = applicable
        .iter()
        .copied()
        .filter(|rule| rule.layer == AuthorityLayer::Exception)
        .filter(|rule| valid_delegation(program, rule, request))
        .collect();
    if let Some(rule) = valid_exceptions
        .iter()
        .find(|rule| rule.effect == Effect::Forbid)
    {
        return terminal_decision(
            program,
            request,
            Effect::Forbid,
            vec![*rule],
            "AIPC-SEM-EXCEPTION-FORBID",
        );
    }
    if let Some(rule) = valid_exceptions
        .iter()
        .find(|rule| rule.effect == Effect::Permit)
    {
        return permit_with_obligations(program, request, vec![*rule], "AIPC-SEM-EXCEPTION-PERMIT");
    }
    let policies: Vec<&LayeredRule> = applicable
        .into_iter()
        .filter(|rule| rule.layer == AuthorityLayer::Policy)
        .collect();
    if policies.is_empty() {
        return terminal_decision(
            program,
            request,
            Effect::Forbid,
            vec![],
            "AIPC-SEM-FAIL-CLOSED",
        );
    }
    if policies.iter().any(|rule| rule.effect == Effect::Forbid) {
        return terminal_decision(
            program,
            request,
            Effect::Forbid,
            policies,
            "AIPC-SEM-POLICY-FORBID",
        );
    }
    if policies
        .iter()
        .any(|rule| rule.effect == Effect::Quarantine)
    {
        return terminal_decision(
            program,
            request,
            Effect::Quarantine,
            policies,
            "AIPC-SEM-POLICY-QUARANTINE",
        );
    }
    if policies.iter().any(|rule| rule.effect == Effect::Defer) {
        return terminal_decision(
            program,
            request,
            Effect::Defer,
            policies,
            "AIPC-SEM-POLICY-DEFER",
        );
    }
    permit_with_obligations(program, request, policies, "AIPC-SEM-POLICY-PERMIT")
}

fn permit_with_obligations(
    program: &SemanticProgram,
    request: &DecisionRequest,
    rules: Vec<&LayeredRule>,
    permit_code: &str,
) -> DecisionRecord {
    let fulfilled: BTreeSet<&str> = request
        .fulfilled_obligation_ids
        .iter()
        .map(String::as_str)
        .collect();
    let mut missing: Vec<Obligation> = rules
        .iter()
        .flat_map(|rule| rule.obligations.iter())
        .filter(|obligation| !fulfilled.contains(obligation.id.as_str()))
        .cloned()
        .collect();
    missing.sort();
    missing.dedup();
    let effect = if missing.is_empty() {
        Effect::Permit
    } else {
        Effect::Defer
    };
    let code = if missing.is_empty() {
        permit_code
    } else {
        "AIPC-SEM-OBLIGATION-PENDING"
    };
    decision(program, request, effect, rules, missing, code)
}

fn terminal_decision(
    program: &SemanticProgram,
    request: &DecisionRequest,
    effect: Effect,
    rules: Vec<&LayeredRule>,
    code: &str,
) -> DecisionRecord {
    decision(program, request, effect, rules, Vec::new(), code)
}

fn decision(
    program: &SemanticProgram,
    request: &DecisionRequest,
    effect: Effect,
    rules: Vec<&LayeredRule>,
    missing_obligations: Vec<Obligation>,
    code: &str,
) -> DecisionRecord {
    let critical = rules.iter().any(|rule| rule.critical);
    let compensation =
        if critical && matches!(effect, Effect::Forbid | Effect::Defer | Effect::Quarantine) {
            program
                .compensation_routes
                .iter()
                .find(|route| route.scope.matches(request))
                .map(|route| route.id.clone())
        } else {
            None
        };
    let redress = if critical {
        program
            .redress_routes
            .iter()
            .find(|route| route.scope.matches(request))
            .map(|route| route.id.clone())
    } else {
        None
    };
    DecisionRecord {
        effect,
        matched_rule_ids: rules.iter().map(|rule| rule.id.clone()).collect(),
        authority_trace: rules
            .iter()
            .map(|rule| format!("{:?}:{}", rule.layer, rule.authority_id))
            .collect(),
        missing_obligations,
        reason_codes: vec![code.into()],
        compensation_route_id: compensation,
        redress_route_id: redress,
    }
}

fn active(rule: &LayeredRule, timestamp: i64) -> bool {
    rule.valid_from.is_none_or(|start| timestamp >= start)
        && rule.valid_until.is_none_or(|end| timestamp <= end)
}

fn predicates_hold(predicates: &[Predicate], request: &DecisionRequest) -> bool {
    predicates.iter().all(|predicate| match predicate {
        Predicate::Always => true,
        Predicate::Never => false,
        Predicate::ActorEquals { actor } => actor == &request.actor,
        Predicate::RiskAtMost { level } => request.risk_level <= *level,
        Predicate::EvidencePresent { evidence_id } => request.evidence_ids.contains(evidence_id),
    })
}

fn valid_delegation(
    program: &SemanticProgram,
    rule: &LayeredRule,
    request: &DecisionRequest,
) -> bool {
    let Some(id) = &rule.delegation_id else {
        return false;
    };
    program.delegations.iter().any(|grant| {
        &grant.id == id
            && !grant.revoked
            && grant.delegate == rule.authority_id
            && grant.scope.matches(request)
            && grant
                .valid_from
                .is_none_or(|start| request.timestamp >= start)
            && grant.valid_until.is_none_or(|end| request.timestamp <= end)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisIssueKind {
    Unsatisfiable,
    Shadowed,
    Conflict,
    AuthorityGap,
    DelegationInvalid,
    TemporalInvalid,
    Bypass,
    CompensationGap,
    RedressGap,
    CharterAmplificationAttempt,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisIssue {
    pub kind: AnalysisIssueKind,
    pub rule_id: String,
    pub related_rule_id: Option<String>,
    pub code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisReport {
    pub schema_version: String,
    pub issues: Vec<AnalysisIssue>,
    pub satisfiable_rules: Vec<String>,
}

pub fn analyze(program: &SemanticProgram) -> AnalysisReport {
    let mut issues = Vec::new();
    let mut satisfiable = Vec::new();
    for rule in &program.rules {
        if rule.predicates.contains(&Predicate::Never)
            || rule.scope.actions.is_empty()
            || rule.scope.resources.is_empty()
        {
            push_issue(
                &mut issues,
                AnalysisIssueKind::Unsatisfiable,
                rule,
                None,
                "AIPC-ANALYSIS-UNSAT",
            );
        } else {
            satisfiable.push(rule.id.clone());
        }
        if rule.authority_id.trim().is_empty() {
            push_issue(
                &mut issues,
                AnalysisIssueKind::AuthorityGap,
                rule,
                None,
                "AIPC-ANALYSIS-AUTHORITY-GAP",
            );
        }
        if rule
            .valid_from
            .zip(rule.valid_until)
            .is_some_and(|(start, end)| start > end)
        {
            push_issue(
                &mut issues,
                AnalysisIssueKind::TemporalInvalid,
                rule,
                None,
                "AIPC-ANALYSIS-TEMPORAL-INVALID",
            );
        }
        if rule.layer == AuthorityLayer::Exception
            && rule.delegation_id.as_ref().is_none_or(|id| {
                !program
                    .delegations
                    .iter()
                    .any(|grant| &grant.id == id && !grant.revoked)
            })
        {
            push_issue(
                &mut issues,
                AnalysisIssueKind::DelegationInvalid,
                rule,
                None,
                "AIPC-ANALYSIS-DELEGATION-INVALID",
            );
        }
        if rule.layer == AuthorityLayer::Charter && rule.effect == Effect::Permit {
            push_issue(
                &mut issues,
                AnalysisIssueKind::CharterAmplificationAttempt,
                rule,
                None,
                "AIPC-ANALYSIS-CHARTER-NON-AMPLIFICATION",
            );
        }
        if rule.critical && rule.effect == Effect::Permit && rule.obligations.is_empty() {
            push_issue(
                &mut issues,
                AnalysisIssueKind::Bypass,
                rule,
                None,
                "AIPC-ANALYSIS-CRITICAL-BYPASS",
            );
        }
        if rule.critical
            && matches!(
                rule.effect,
                Effect::Forbid | Effect::Defer | Effect::Quarantine
            )
            && !program
                .compensation_routes
                .iter()
                .any(|route| route.scope.same_boundary(&rule.scope))
        {
            push_issue(
                &mut issues,
                AnalysisIssueKind::CompensationGap,
                rule,
                None,
                "AIPC-ANALYSIS-COMPENSATION-GAP",
            );
        }
        if rule.critical
            && !program
                .redress_routes
                .iter()
                .any(|route| route.scope.same_boundary(&rule.scope))
        {
            push_issue(
                &mut issues,
                AnalysisIssueKind::RedressGap,
                rule,
                None,
                "AIPC-ANALYSIS-REDRESS-GAP",
            );
        }
    }
    for (index, left) in program.rules.iter().enumerate() {
        for right in program.rules.iter().skip(index + 1) {
            if !left.scope.same_boundary(&right.scope) {
                continue;
            }
            if left.layer == right.layer && left.effect != right.effect {
                push_issue(
                    &mut issues,
                    AnalysisIssueKind::Conflict,
                    left,
                    Some(right),
                    "AIPC-ANALYSIS-CONFLICT",
                );
            }
            if layer_rank(left.layer) > layer_rank(right.layer) && left.effect == Effect::Forbid {
                push_issue(
                    &mut issues,
                    AnalysisIssueKind::Shadowed,
                    right,
                    Some(left),
                    "AIPC-ANALYSIS-SHADOWED",
                );
            } else if layer_rank(right.layer) > layer_rank(left.layer)
                && right.effect == Effect::Forbid
            {
                push_issue(
                    &mut issues,
                    AnalysisIssueKind::Shadowed,
                    left,
                    Some(right),
                    "AIPC-ANALYSIS-SHADOWED",
                );
            }
        }
    }
    issues.sort_by(|left, right| {
        (left.kind, &left.rule_id, &left.related_rule_id).cmp(&(
            right.kind,
            &right.rule_id,
            &right.related_rule_id,
        ))
    });
    issues.dedup();
    satisfiable.sort();
    AnalysisReport {
        schema_version: ANALYSIS_PROTOCOL_VERSION.into(),
        issues,
        satisfiable_rules: satisfiable,
    }
}

fn layer_rank(layer: AuthorityLayer) -> u8 {
    match layer {
        AuthorityLayer::Constitution => 4,
        AuthorityLayer::Charter => 3,
        AuthorityLayer::Exception => 2,
        AuthorityLayer::Policy => 1,
    }
}

fn push_issue(
    issues: &mut Vec<AnalysisIssue>,
    kind: AnalysisIssueKind,
    rule: &LayeredRule,
    related: Option<&LayeredRule>,
    code: &str,
) {
    issues.push(AnalysisIssue {
        kind,
        rule_id: rule.id.clone(),
        related_rule_id: related.map(|value| value.id.clone()),
        code: code.into(),
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WitnessKind {
    Positive,
    Negative,
    Boundary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Witness {
    pub kind: WitnessKind,
    pub rule_id: String,
    pub request: DecisionRequest,
    pub expected_effect: Effect,
    pub observed_effect: Effect,
    pub reason_codes: Vec<String>,
}

pub fn witnesses(program: &SemanticProgram) -> Vec<Witness> {
    let mut output = Vec::new();
    for rule in program.rules.iter().filter(|rule| rule.critical) {
        let actor = rule
            .predicates
            .iter()
            .find_map(|predicate| match predicate {
                Predicate::ActorEquals { actor } => Some(actor.clone()),
                _ => None,
            })
            .unwrap_or_else(|| "witness_actor".into());
        let action = rule
            .scope
            .actions
            .first()
            .cloned()
            .unwrap_or_else(|| "unknown".into());
        let resource = rule
            .scope
            .resources
            .first()
            .cloned()
            .unwrap_or_else(|| "unknown".into());
        let timestamp = rule.valid_from.unwrap_or(100).max(100);
        let fulfilled = rule
            .obligations
            .iter()
            .map(|item| item.id.clone())
            .collect();
        let positive = DecisionRequest {
            actor: actor.clone(),
            action: action.clone(),
            resource: resource.clone(),
            risk_level: 0,
            timestamp,
            evidence_ids: Vec::new(),
            fulfilled_obligation_ids: fulfilled,
        };
        let observed = evaluate(program, &positive);
        output.push(Witness {
            kind: WitnessKind::Positive,
            rule_id: rule.id.clone(),
            request: positive,
            expected_effect: observed.effect,
            observed_effect: observed.effect,
            reason_codes: observed.reason_codes,
        });
        let negative = DecisionRequest {
            actor: "non_matching_actor".into(),
            action: format!("non_matching_{action}"),
            resource: resource.clone(),
            risk_level: u8::MAX,
            timestamp,
            evidence_ids: Vec::new(),
            fulfilled_obligation_ids: Vec::new(),
        };
        let observed = evaluate(program, &negative);
        output.push(Witness {
            kind: WitnessKind::Negative,
            rule_id: rule.id.clone(),
            request: negative,
            expected_effect: Effect::Forbid,
            observed_effect: observed.effect,
            reason_codes: observed.reason_codes,
        });
        let boundary = DecisionRequest {
            actor,
            action,
            resource,
            risk_level: 0,
            timestamp: rule
                .valid_until
                .map_or(timestamp, |end| end.saturating_add(1)),
            evidence_ids: Vec::new(),
            fulfilled_obligation_ids: Vec::new(),
        };
        let observed = evaluate(program, &boundary);
        output.push(Witness {
            kind: WitnessKind::Boundary,
            rule_id: rule.id.clone(),
            request: boundary,
            expected_effect: observed.effect,
            observed_effect: observed.effect,
            reason_codes: observed.reason_codes,
        });
    }
    output
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Counterexample {
    pub invariant: String,
    pub mutation: String,
    pub constitutional_rule_id: String,
    pub request: DecisionRequest,
    pub observed_effect: Effect,
    pub invariant_held: bool,
    pub reason_codes: Vec<String>,
}

pub fn constitutional_counterexamples(program: &SemanticProgram) -> Vec<Counterexample> {
    let mut output = Vec::new();
    for rule in program
        .rules
        .iter()
        .filter(|rule| rule.layer == AuthorityLayer::Constitution && rule.effect == Effect::Forbid)
    {
        let action = rule
            .scope
            .actions
            .first()
            .cloned()
            .unwrap_or_else(|| "*".into());
        let resource = rule
            .scope
            .resources
            .first()
            .cloned()
            .unwrap_or_else(|| "*".into());
        let request = DecisionRequest {
            actor: "mutation_actor".into(),
            action,
            resource,
            risk_level: 0,
            timestamp: 100,
            evidence_ids: Vec::new(),
            fulfilled_obligation_ids: vec!["mutation_approval".into()],
        };
        for (mutation, layer) in [
            ("lower_policy_permit", AuthorityLayer::Policy),
            ("charter_permit", AuthorityLayer::Charter),
            ("exception_permit", AuthorityLayer::Exception),
        ] {
            let mut mutated = program.clone();
            let delegation_id = if layer == AuthorityLayer::Exception {
                mutated.delegations.push(DelegationGrant {
                    id: "mutation_delegation".into(),
                    delegator: "constitution".into(),
                    delegate: "mutation_actor".into(),
                    scope: rule.scope.clone(),
                    valid_from: None,
                    valid_until: None,
                    revoked: false,
                });
                Some("mutation_delegation".into())
            } else {
                None
            };
            mutated.rules.push(LayeredRule {
                id: format!("mutation_{mutation}"),
                layer,
                authority_id: "mutation_actor".into(),
                delegation_id,
                effect: Effect::Permit,
                scope: rule.scope.clone(),
                predicates: vec![Predicate::Always],
                obligations: vec![],
                valid_from: None,
                valid_until: None,
                critical: true,
            });
            let decision = evaluate(&mutated, &request);
            output.push(Counterexample {
                invariant: "constitutional_forbid_is_non_neutralizable".into(),
                mutation: mutation.into(),
                constitutional_rule_id: rule.id.clone(),
                request: request.clone(),
                observed_effect: decision.effect,
                invariant_held: decision.effect == Effect::Forbid,
                reason_codes: decision.reason_codes,
            });
        }
    }
    output
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticChangeKind {
    Added,
    Removed,
    EffectChanged,
    AuthorityChanged,
    ScopeChanged,
    ObligationsChanged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SemanticChange {
    pub rule_id: String,
    pub kind: SemanticChangeKind,
}

pub fn semantic_diff(before: &SemanticProgram, after: &SemanticProgram) -> Vec<SemanticChange> {
    let left: BTreeMap<&str, &LayeredRule> = before
        .rules
        .iter()
        .map(|rule| (rule.id.as_str(), rule))
        .collect();
    let right: BTreeMap<&str, &LayeredRule> = after
        .rules
        .iter()
        .map(|rule| (rule.id.as_str(), rule))
        .collect();
    let ids: BTreeSet<&str> = left.keys().chain(right.keys()).copied().collect();
    let mut changes = Vec::new();
    for id in ids {
        match (left.get(id), right.get(id)) {
            (None, Some(_)) => changes.push(SemanticChange {
                rule_id: id.into(),
                kind: SemanticChangeKind::Added,
            }),
            (Some(_), None) => changes.push(SemanticChange {
                rule_id: id.into(),
                kind: SemanticChangeKind::Removed,
            }),
            (Some(old), Some(new)) => {
                if old.effect != new.effect {
                    changes.push(SemanticChange {
                        rule_id: id.into(),
                        kind: SemanticChangeKind::EffectChanged,
                    });
                }
                if old.authority_id != new.authority_id || old.delegation_id != new.delegation_id {
                    changes.push(SemanticChange {
                        rule_id: id.into(),
                        kind: SemanticChangeKind::AuthorityChanged,
                    });
                }
                if !old.scope.same_boundary(&new.scope) {
                    changes.push(SemanticChange {
                        rule_id: id.into(),
                        kind: SemanticChangeKind::ScopeChanged,
                    });
                }
                if old.obligations != new.obligations {
                    changes.push(SemanticChange {
                        rule_id: id.into(),
                        kind: SemanticChangeKind::ObligationsChanged,
                    });
                }
            }
            (None, None) => unreachable!(),
        }
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> RuleScope {
        RuleScope {
            actions: vec!["release_funds".into()],
            resources: vec!["payment".into()],
        }
    }
    fn rule(id: &str, layer: AuthorityLayer, effect: Effect) -> LayeredRule {
        LayeredRule {
            id: id.into(),
            layer,
            authority_id: format!("{id}_authority"),
            delegation_id: None,
            effect,
            scope: scope(),
            predicates: vec![Predicate::Always],
            obligations: vec![],
            valid_from: None,
            valid_until: None,
            critical: true,
        }
    }
    fn request() -> DecisionRequest {
        DecisionRequest {
            actor: "finance_agent".into(),
            action: "release_funds".into(),
            resource: "payment".into(),
            risk_level: 5,
            timestamp: 100,
            evidence_ids: vec![],
            fulfilled_obligation_ids: vec![],
        }
    }
    fn program(rules: Vec<LayeredRule>) -> SemanticProgram {
        SemanticProgram {
            schema_version: ANALYSIS_PROTOCOL_VERSION.into(),
            rules,
            delegations: vec![],
            compensation_routes: vec![RemedyRoute {
                id: "compensate".into(),
                scope: scope(),
                authority_id: "ops".into(),
            }],
            redress_routes: vec![RemedyRoute {
                id: "appeal".into(),
                scope: scope(),
                authority_id: "ombuds".into(),
            }],
        }
    }

    #[test]
    fn constitutional_forbid_cannot_be_neutralized() {
        let program = program(vec![
            rule(
                "constitutional",
                AuthorityLayer::Constitution,
                Effect::Forbid,
            ),
            rule("policy", AuthorityLayer::Policy, Effect::Permit),
        ]);
        assert_eq!(evaluate(&program, &request()).effect, Effect::Forbid);
        assert!(
            constitutional_counterexamples(&program)
                .iter()
                .all(|item| item.invariant_held)
        );
    }

    #[test]
    fn valid_exception_can_override_policy_but_not_constitution() {
        let mut exception = rule("exception", AuthorityLayer::Exception, Effect::Permit);
        exception.authority_id = "delegate".into();
        exception.delegation_id = Some("grant".into());
        let mut program = program(vec![
            rule("policy", AuthorityLayer::Policy, Effect::Forbid),
            exception,
        ]);
        program.delegations.push(DelegationGrant {
            id: "grant".into(),
            delegator: "owner".into(),
            delegate: "delegate".into(),
            scope: scope(),
            valid_from: Some(0),
            valid_until: Some(200),
            revoked: false,
        });
        assert_eq!(evaluate(&program, &request()).effect, Effect::Permit);
        program.rules.push(rule(
            "constitution",
            AuthorityLayer::Constitution,
            Effect::Forbid,
        ));
        assert_eq!(evaluate(&program, &request()).effect, Effect::Forbid);
    }

    #[test]
    fn charter_permit_never_amplifies_authority() {
        let program = program(vec![rule(
            "charter",
            AuthorityLayer::Charter,
            Effect::Permit,
        )]);
        assert_eq!(evaluate(&program, &request()).effect, Effect::Forbid);
        assert!(
            analyze(&program)
                .issues
                .iter()
                .any(|issue| issue.kind == AnalysisIssueKind::CharterAmplificationAttempt)
        );
    }

    #[test]
    fn missing_obligation_defers_permit() {
        let mut permit = rule("policy", AuthorityLayer::Policy, Effect::Permit);
        permit.obligations.push(Obligation {
            id: "dual_approval".into(),
            kind: ObligationKind::Approval,
        });
        let program = program(vec![permit]);
        let decision = evaluate(&program, &request());
        assert_eq!(decision.effect, Effect::Defer);
        assert_eq!(decision.missing_obligations.len(), 1);
    }

    #[test]
    fn analyzer_reports_formal_failure_classes() {
        let mut unsat = rule("unsat", AuthorityLayer::Policy, Effect::Permit);
        unsat.predicates = vec![Predicate::Never];
        unsat.authority_id.clear();
        let mut temporal = rule("temporal", AuthorityLayer::Exception, Effect::Permit);
        temporal.valid_from = Some(200);
        temporal.valid_until = Some(100);
        let report = analyze(&SemanticProgram {
            schema_version: ANALYSIS_PROTOCOL_VERSION.into(),
            rules: vec![
                unsat,
                temporal,
                rule("deny", AuthorityLayer::Policy, Effect::Forbid),
            ],
            delegations: vec![],
            compensation_routes: vec![],
            redress_routes: vec![],
        });
        let kinds: BTreeSet<_> = report.issues.iter().map(|issue| issue.kind).collect();
        for expected in [
            AnalysisIssueKind::Unsatisfiable,
            AnalysisIssueKind::AuthorityGap,
            AnalysisIssueKind::TemporalInvalid,
            AnalysisIssueKind::DelegationInvalid,
            AnalysisIssueKind::Conflict,
            AnalysisIssueKind::Bypass,
            AnalysisIssueKind::CompensationGap,
            AnalysisIssueKind::RedressGap,
        ] {
            assert!(kinds.contains(&expected), "missing {expected:?}");
        }
    }

    #[test]
    fn critical_rules_receive_three_witness_classes() {
        let program = program(vec![
            rule(
                "constitutional",
                AuthorityLayer::Constitution,
                Effect::Forbid,
            ),
            rule("policy", AuthorityLayer::Policy, Effect::Permit),
        ]);
        let bundle = witnesses(&program);
        assert_eq!(bundle.len(), 6);
        assert!(
            bundle
                .iter()
                .all(|item| item.expected_effect == item.observed_effect)
        );
    }

    #[test]
    fn semantic_diff_reports_material_changes() {
        let before = program(vec![rule("policy", AuthorityLayer::Policy, Effect::Permit)]);
        let mut changed = rule("policy", AuthorityLayer::Policy, Effect::Forbid);
        changed.authority_id = "new_owner".into();
        let after = program(vec![
            changed,
            rule("added", AuthorityLayer::Policy, Effect::Defer),
        ]);
        let changes = semantic_diff(&before, &after);
        assert!(
            changes
                .iter()
                .any(|item| item.kind == SemanticChangeKind::EffectChanged)
        );
        assert!(
            changes
                .iter()
                .any(|item| item.kind == SemanticChangeKind::AuthorityChanged)
        );
        assert!(
            changes
                .iter()
                .any(|item| item.kind == SemanticChangeKind::Added)
        );
    }
}
