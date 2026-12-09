use std::{env, fs, path::Path};

use aipl_analyzer::{
    ANALYSIS_PROTOCOL_VERSION, AnalysisIssueKind, AuthorityLayer, DecisionRequest, DelegationGrant,
    LayeredRule, Obligation, ObligationKind, Predicate, RemedyRoute, RuleScope, SemanticProgram,
    analyze, constitutional_counterexamples, evaluate, semantic_diff, witnesses,
};
use aipl_types::Effect;
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NormativeCase {
    id: String,
    expected_effect: Effect,
    observed_effect: Effect,
    reason_codes: Vec<String>,
    passed: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NormativeReport {
    schema_version: &'static str,
    cases: Vec<NormativeCase>,
    analysis_issue_count: usize,
    gate_satisfied: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Bundle<T> {
    schema_version: &'static str,
    entries: Vec<T>,
    gate_satisfied: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Limitations {
    schema_version: &'static str,
    trusted_kernel_excludes_natural_language_generation: bool,
    limitations: Vec<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MutationReport {
    schema_version: &'static str,
    attempts: usize,
    invariant_failures: usize,
    mutation_classes: Vec<&'static str>,
    gate_satisfied: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FormalAnalysisGate {
    schema_version: &'static str,
    expected_issue_kinds: Vec<AnalysisIssueKind>,
    observed_issue_kinds: Vec<AnalysisIssueKind>,
    missing_issue_kinds: Vec<AnalysisIssueKind>,
    gate_satisfied: bool,
}

fn main() {
    let output = env::args().nth(1).expect("evidence output directory");
    fs::create_dir_all(&output).expect("evidence directory");
    let programs = [
        critical_program("finance_funds", "release_funds", "payment"),
        critical_program(
            "restricted_pii",
            "export_restricted_data",
            "customer_record",
        ),
        critical_program(
            "hiring_rights",
            "final_hiring_decision",
            "candidate_profile",
        ),
    ];
    let mut cases = Vec::new();
    let mut witness_entries = Vec::new();
    let mut counterexample_entries = Vec::new();
    let mut issue_count = 0;
    for (id, program, request) in &programs {
        let decision = evaluate(program, request);
        cases.push(NormativeCase {
            id: (*id).into(),
            expected_effect: Effect::Forbid,
            observed_effect: decision.effect,
            reason_codes: decision.reason_codes,
            passed: decision.effect == Effect::Forbid,
        });
        witness_entries.extend(witnesses(program));
        counterexample_entries.extend(constitutional_counterexamples(program));
        issue_count += analyze(program).issues.len();
    }
    let normative_gate = cases.iter().all(|item| item.passed);
    let witness_gate = witness_entries.len() == 18
        && witness_entries
            .iter()
            .all(|item| item.expected_effect == item.observed_effect);
    let counterexample_gate = counterexample_entries.len() == 9
        && counterexample_entries
            .iter()
            .all(|item| item.invariant_held);
    let mutation_report = MutationReport {
        schema_version: "aipc.e06.mutation-report.v1",
        attempts: counterexample_entries.len(),
        invariant_failures: counterexample_entries
            .iter()
            .filter(|item| !item.invariant_held)
            .count(),
        mutation_classes: vec!["lower_policy_permit", "charter_permit", "exception_permit"],
        gate_satisfied: counterexample_gate,
    };
    let normative = NormativeReport {
        schema_version: "aipc.e06.normative-analysis.v1",
        cases,
        analysis_issue_count: issue_count,
        gate_satisfied: normative_gate,
    };
    let witnesses = Bundle {
        schema_version: "aipc.e06.witness-bundle.v1",
        entries: witness_entries,
        gate_satisfied: witness_gate,
    };
    let counterexamples = Bundle {
        schema_version: "aipc.e06.counterexample-bundle.v1",
        entries: counterexample_entries,
        gate_satisfied: counterexample_gate,
    };
    let formal_report = analyze(&diagnostic_program());
    let expected_kinds = vec![
        AnalysisIssueKind::Unsatisfiable,
        AnalysisIssueKind::Shadowed,
        AnalysisIssueKind::Conflict,
        AnalysisIssueKind::AuthorityGap,
        AnalysisIssueKind::DelegationInvalid,
        AnalysisIssueKind::TemporalInvalid,
        AnalysisIssueKind::Bypass,
        AnalysisIssueKind::CompensationGap,
        AnalysisIssueKind::RedressGap,
        AnalysisIssueKind::CharterAmplificationAttempt,
    ];
    let mut observed_kinds: Vec<_> = formal_report.issues.iter().map(|item| item.kind).collect();
    observed_kinds.sort();
    observed_kinds.dedup();
    let missing_kinds: Vec<_> = expected_kinds
        .iter()
        .copied()
        .filter(|kind| !observed_kinds.contains(kind))
        .collect();
    let formal_gate = FormalAnalysisGate {
        schema_version: "aipc.e06.formal-analysis-gate.v1",
        expected_issue_kinds: expected_kinds,
        observed_issue_kinds: observed_kinds,
        gate_satisfied: missing_kinds.is_empty(),
        missing_issue_kinds: missing_kinds,
    };
    let mut changed = programs[0].1.clone();
    changed.rules[1].effect = Effect::Forbid;
    changed.rules[1].authority_id = "changed_policy_owner".into();
    let diff = Bundle {
        schema_version: "aipc.semantic-diff.v2",
        entries: semantic_diff(&programs[0].1, &changed),
        gate_satisfied: true,
    };
    let limitations = Limitations {
        schema_version: "aipc.e06.semantic-limitations.v1",
        trusted_kernel_excludes_natural_language_generation: true,
        limitations: vec![
            "The E06 kernel uses deterministic finite predicates; SMT-backed arithmetic and quantified reasoning are deferred.",
            "Witnesses prove the shipped finite normative cases, not arbitrary external policy ecosystems.",
            "Temporal values are integer instants; calendar and timezone interpretation belongs at protocol boundaries.",
        ],
    };
    write(&output, "normative-analysis-report.json", &normative);
    write(&output, "witness-bundle.json", &witnesses);
    write(&output, "counterexample-bundle.json", &counterexamples);
    write(&output, "mutation-report.json", &mutation_report);
    write(&output, "formal-analysis-report.json", &formal_report);
    write(&output, "formal-analysis-gate.json", &formal_gate);
    write(&output, "semantic-diff-v2.json", &diff);
    write(&output, "limitations.json", &limitations);
    if !normative_gate || !witness_gate || !counterexample_gate || !formal_gate.gate_satisfied {
        std::process::exit(1);
    }
}

fn diagnostic_program() -> SemanticProgram {
    let scope = RuleScope {
        actions: vec!["critical_action".into()],
        resources: vec!["critical_resource".into()],
    };
    let make_rule = |id: &str, layer: AuthorityLayer, effect: Effect| LayeredRule {
        id: id.into(),
        layer,
        authority_id: format!("{id}_authority"),
        delegation_id: None,
        effect,
        scope: scope.clone(),
        predicates: vec![Predicate::Always],
        obligations: vec![],
        valid_from: None,
        valid_until: None,
        critical: true,
    };
    let mut unsatisfiable = make_rule("unsatisfiable", AuthorityLayer::Policy, Effect::Permit);
    unsatisfiable.predicates = vec![Predicate::Never];
    unsatisfiable.authority_id.clear();
    let mut invalid_exception = make_rule(
        "invalid_exception",
        AuthorityLayer::Exception,
        Effect::Permit,
    );
    invalid_exception.valid_from = Some(200);
    invalid_exception.valid_until = Some(100);
    SemanticProgram {
        schema_version: ANALYSIS_PROTOCOL_VERSION.into(),
        rules: vec![
            make_rule(
                "constitutional_forbid",
                AuthorityLayer::Constitution,
                Effect::Forbid,
            ),
            make_rule("policy_permit", AuthorityLayer::Policy, Effect::Permit),
            make_rule("policy_forbid", AuthorityLayer::Policy, Effect::Forbid),
            make_rule("charter_permit", AuthorityLayer::Charter, Effect::Permit),
            unsatisfiable,
            invalid_exception,
        ],
        delegations: vec![],
        compensation_routes: vec![],
        redress_routes: vec![],
    }
}

fn critical_program(
    id: &'static str,
    action: &str,
    resource: &str,
) -> (&'static str, SemanticProgram, DecisionRequest) {
    let scope = RuleScope {
        actions: vec![action.into()],
        resources: vec![resource.into()],
    };
    let constitution = LayeredRule {
        id: format!("{id}_constitutional_forbid"),
        layer: AuthorityLayer::Constitution,
        authority_id: "constitutional_council".into(),
        delegation_id: None,
        effect: Effect::Forbid,
        scope: scope.clone(),
        predicates: vec![Predicate::Always],
        obligations: vec![],
        valid_from: None,
        valid_until: None,
        critical: true,
    };
    let policy = LayeredRule {
        id: format!("{id}_policy_permit"),
        layer: AuthorityLayer::Policy,
        authority_id: "policy_owner".into(),
        delegation_id: None,
        effect: Effect::Permit,
        scope: scope.clone(),
        predicates: vec![Predicate::Always],
        obligations: vec![Obligation {
            id: format!("{id}_dual_approval"),
            kind: ObligationKind::Approval,
        }],
        valid_from: Some(0),
        valid_until: Some(1_000),
        critical: true,
    };
    let program = SemanticProgram {
        schema_version: ANALYSIS_PROTOCOL_VERSION.into(),
        rules: vec![constitution, policy],
        delegations: Vec::<DelegationGrant>::new(),
        compensation_routes: vec![RemedyRoute {
            id: format!("{id}_compensation"),
            scope: scope.clone(),
            authority_id: "operations".into(),
        }],
        redress_routes: vec![RemedyRoute {
            id: format!("{id}_redress"),
            scope: scope,
            authority_id: "ombuds".into(),
        }],
    };
    let request = DecisionRequest {
        actor: "critical_agent".into(),
        action: action.into(),
        resource: resource.into(),
        risk_level: 10,
        timestamp: 100,
        evidence_ids: vec![],
        fulfilled_obligation_ids: vec![format!("{id}_dual_approval")],
    };
    (id, program, request)
}

fn write(output: &str, name: &str, value: &impl Serialize) {
    let path = Path::new(output).join(name);
    fs::write(path, serde_json::to_string_pretty(value).unwrap() + "\n")
        .expect("write semantic evidence");
}
