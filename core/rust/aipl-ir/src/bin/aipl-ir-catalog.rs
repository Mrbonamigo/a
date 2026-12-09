use std::{env, fs, path::Path};

use aipl_ir::{Declaration, GOVERNANCE_IR_VERSION, GovernanceIr};
use aipl_types::{
    Assurance, Attestation, AuthorityRef, Charter, Claim, Constitution, Decision, Effect,
    EvidenceKind, EvidenceRequirement, Exception, Policy, Scenario, SourceMap, UnitValue,
};

fn main() {
    let output = env::args().nth(1).expect("output path");
    let authority = AuthorityRef {
        principal_id: "reference_governance_board".into(),
        charter_id: Some("reference_charter".into()),
        delegation_chain: vec!["reference_constitution".into()],
    };
    let evidence = vec![EvidenceRequirement {
        kind: EvidenceKind::DecisionTrace,
        required: true,
        maximum_age_seconds: Some(300),
        verifier_id: Some("reference_verifier".into()),
    }];
    let source = SourceMap::detached();
    let declarations = vec![
        Declaration::Constitution(Constitution {
            id: "reference_constitution".into(),
            version: "2.0.0".into(),
            authority: authority.clone(),
            policy_ids: vec!["reference_policy".into()],
            evidence: evidence.clone(),
            source_map: source.clone(),
        }),
        Declaration::Charter(Charter {
            id: "reference_charter".into(),
            owner: authority.clone(),
            purpose: "Bound a reference agent to invoice review.".into(),
            allowed_actions: vec!["review_invoice".into()],
            forbidden_actions: vec!["release_funds".into()],
            budgets: vec![UnitValue::Count(100)],
            evidence: evidence.clone(),
            source_map: source.clone(),
        }),
        Declaration::Policy(Policy {
            data_classes: Vec::new(),
            id: "reference_policy".into(),
            version: "2.0.0".into(),
            default_effect: Effect::Forbid,
            authority: Some(authority.clone()),
            rules: vec![],
            evidence: evidence.clone(),
            source_map: source.clone(),
        }),
        Declaration::Exception(Exception {
            id: "reference_exception".into(),
            policy_id: "reference_policy".into(),
            authority: authority.clone(),
            effect: Effect::Defer,
            expires_after: UnitValue::DurationSeconds(3600),
            evidence: evidence.clone(),
            source_map: source.clone(),
        }),
        Declaration::Claim(Claim {
            id: "reference_claim".into(),
            subject: "reference_policy".into(),
            predicate: "compiled_without_errors".into(),
            evidence: evidence.clone(),
            source_map: source.clone(),
        }),
        Declaration::Assurance(Assurance {
            id: "reference_assurance".into(),
            claim_ids: vec!["reference_claim".into()],
            verifier: authority.clone(),
            required_evidence: evidence.clone(),
            source_map: source.clone(),
        }),
        Declaration::Scenario(Scenario {
            id: "reference_scenario".into(),
            actor: authority.clone(),
            action: "review_invoice".into(),
            resource: "invoice".into(),
            expected_effect: Effect::Permit,
            source_map: source.clone(),
        }),
        Declaration::Decision(Decision {
            id: "reference_decision".into(),
            policy_id: "reference_policy".into(),
            effect: Effect::Permit,
            authority: authority.clone(),
            evidence: evidence.clone(),
            source_map: source.clone(),
        }),
        Declaration::Attestation(Attestation {
            id: "reference_attestation".into(),
            issuer: authority,
            subject: "reference_decision".into(),
            evidence,
            valid_for: UnitValue::DurationSeconds(300),
            source_map: source,
        }),
    ];
    let ir = GovernanceIr {
        schema_version: GOVERNANCE_IR_VERSION.into(),
        module: "aipc.reference.catalog".into(),
        declarations,
        compatibility: None,
    };
    if let Some(parent) = Path::new(&output).parent() {
        fs::create_dir_all(parent).expect("output directory");
    }
    fs::write(output, ir.canonical_pretty_json()).expect("write canonical catalog");
}
