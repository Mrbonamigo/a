use std::{collections::BTreeSet, env, fs, path::PathBuf};

use aipc_authority::{
    AuthoritySigner, AuthorityTrustStore, CharterDraft, CharterEnvelope,
    ConstitutionAuthorityPolicy, PrincipalIdentity, PrincipalKind,
};
use aipc_crypto::sha256_digest;
use aipc_decision::{
    DecisionCorrectnessProof, DecisionEffect, DecisionEngine, DecisionEnvelope, DecisionPolicy,
    DecisionRequest,
};
use aipl_ir::{Declaration, GovernanceIr};
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct EvaluatedScenario {
    change_id: String,
    action: String,
    actor: String,
    semantic_hash: String,
    decision: DecisionEnvelope,
    correctness: DecisionCorrectnessProof,
}

struct CompiledGovernanceContext {
    ir: GovernanceIr,
    scenario_count: usize,
    semantic_hash: String,
    policy: DecisionPolicy,
    charter: CharterEnvelope,
    expired_break_glass_charter: CharterEnvelope,
    signer: AuthoritySigner,
    constitution: ConstitutionAuthorityPolicy,
}

fn build_governance_context(
    aipl_source: &str,
    now: i64,
) -> Result<CompiledGovernanceContext, String> {
    let source_name = "release/governance/aipc-self-governance.aipl";
    let module = aipl_compiler::v3::compile_module(source_name, aipl_source).map_err(|errors| {
        errors
            .iter()
            .map(|error| format!("{source_name}:{error}"))
            .collect::<Vec<_>>()
            .join("; ")
    })?;
    // The scenarios written next to the rules are the first gate: a source whose own
    // expectations fail governs nothing.
    let scenarios = aipc_decision::scenario::run_scenarios(&module)?;
    if let Some(failed) = scenarios.iter().find(|result| !result.passed) {
        return Err(format!(
            "self-governance scenario {} (line {}) failed: {}",
            failed.id,
            failed.line,
            failed.detail.clone().unwrap_or_default()
        ));
    }
    let scenario_count = scenarios.len();
    let ir = module.ir;
    let semantic_hash = ir.semantic_hash();
    let policies = DecisionPolicy::from_governance_ir(&ir).map_err(|e| e.to_string())?;
    let policy = policies
        .into_iter()
        .next()
        .ok_or("no DecisionPolicy lowered from self-governance AIPL")?;

    let ir_charter = ir
        .declarations
        .iter()
        .find_map(|decl| match decl {
            Declaration::Charter(c) => Some(c),
            _ => None,
        })
        .ok_or("self-governance AIPL missing charter declaration")?;

    let authority_id = ir
        .declarations
        .iter()
        .find_map(|decl| match decl {
            Declaration::Constitution(c) => Some(c.authority.principal_id.clone()),
            _ => None,
        })
        .unwrap_or_else(|| "release_governance_board".into());

    // The Charter grants exactly what the source declares; nothing is inferred from the rules.
    let capabilities: BTreeSet<String> = ir_charter.allowed_actions.iter().cloned().collect();

    let signer = AuthoritySigner::ecdsa_p384("e22-release-authority", &authority_id, &[23u8; 48])
        .map_err(|e| e.to_string())?;
    let mldsa_signer =
        AuthoritySigner::ml_dsa_65("e22-release-authority", &authority_id, &[23u8; 32])
            .map_err(|e| e.to_string())?;
    let constitution = ConstitutionAuthorityPolicy {
        trusted_authorities: AuthorityTrustStore::default()
            .with_key(signer.trusted_key())
            .with_key(mldsa_signer.trusted_key()),
        ..ConstitutionAuthorityPolicy::default()
    };

    let mut charter = CharterEnvelope::issue_signed(
        CharterDraft {
            id: ir_charter.id.clone(),
            version: "2.0.0".into(),
            principal: PrincipalIdentity {
                id: ir_charter.owner.principal_id.clone(),
                kind: PrincipalKind::Service,
                provider: "aipc-release-governance".into(),
                subject: ir_charter.owner.principal_id.clone(),
                active: true,
            },
            owner_id: Some(authority_id.clone()),
            sponsor_id: Some(authority_id.clone()),
            purpose: Some(ir_charter.purpose.clone()),
            capabilities: capabilities.iter().cloned().collect(),
            prohibitions: ir_charter.forbidden_actions.clone(),
            budgets: vec![],
            parent_charter_id: None,
            delegated_by: None,
            issued_at_epoch: now - 60,
            expires_at_epoch: now + 86_400,
            attributes: Default::default(),
        },
        &signer,
    )
    .map_err(|e| e.to_string())?;
    charter
        .add_signature(&mldsa_signer)
        .map_err(|e| e.to_string())?;

    let mut expired_break_glass_charter = CharterEnvelope::issue_signed(
        CharterDraft {
            id: "ReferenceBreakGlassExpired".into(),
            version: "2.0.0".into(),
            principal: PrincipalIdentity {
                id: ir_charter.owner.principal_id.clone(),
                kind: PrincipalKind::Service,
                provider: "aipc-release-governance".into(),
                subject: ir_charter.owner.principal_id.clone(),
                active: true,
            },
            owner_id: Some(authority_id.clone()),
            sponsor_id: Some(authority_id),
            purpose: Some("Expired break-glass charter".into()),
            capabilities: capabilities.into_iter().collect(),
            prohibitions: ir_charter.forbidden_actions.clone(),
            budgets: vec![],
            parent_charter_id: None,
            delegated_by: None,
            issued_at_epoch: now - 3600,
            expires_at_epoch: now - 10,
            attributes: Default::default(),
        },
        &signer,
    )
    .map_err(|e| e.to_string())?;
    expired_break_glass_charter
        .add_signature(&mldsa_signer)
        .map_err(|e| e.to_string())?;

    Ok(CompiledGovernanceContext {
        ir,
        scenario_count,
        semantic_hash,
        policy,
        charter,
        expired_break_glass_charter,
        signer,
        constitution,
    })
}

fn evaluate_change(
    ctx: &CompiledGovernanceContext,
    engine: &DecisionEngine,
    change_id: &str,
    actor: &str,
    action: &str,
    charter: &CharterEnvelope,
    payload: Value,
    now: i64,
) -> Result<EvaluatedScenario, String> {
    let tool_schema_hash = format!(
        "sha256:{}",
        sha256_digest(b"aipc.self-governance.change.v2")
    );
    let request = DecisionRequest {
        request_id: change_id.into(),
        principal_id: actor.into(),
        charter_id: charter.draft.id.clone(),
        action: action.into(),
        resource: "*".into(),
        payload,
        tool_schema_hash,
        nonce: format!("nonce:{change_id}:{now}"),
        idempotency_key: format!("idem:{change_id}"),
        requested_at_epoch: now,
        // What the release node asserts about the moment of the request.
        context: json!({
            "now_epoch": now,
            "break_glass_deadline_epoch": now + 4 * 3600,
            "evidence": ["incident_opened"],
        }),
        resource_attributes: serde_json::Value::Null,
    };
    let (decision, correctness) = engine
        .decide(&request, charter, &ctx.policy, now)
        .map_err(|e| e.to_string())?;
    Ok(EvaluatedScenario {
        change_id: change_id.into(),
        action: action.into(),
        actor: actor.into(),
        semantic_hash: ctx.semantic_hash.clone(),
        decision,
        correctness,
    })
}

fn write_json(path: PathBuf, value: Value) -> Result<(), String> {
    fs::write(
        path,
        serde_json::to_string_pretty(&value).map_err(|e| e.to_string())? + "\n",
    )
    .map_err(|e| e.to_string())
}

fn main() -> Result<(), String> {
    let root = PathBuf::from(env::args().nth(1).ok_or("repository root required")?);
    let aipl_path = root.join("release/governance/aipc-self-governance.aipl");
    let aipl_source = fs::read_to_string(&aipl_path)
        .map_err(|e| format!("cannot read {}: {e}", aipl_path.display()))?;
    let now = 1_800_000_000i64;
    let ctx = build_governance_context(&aipl_source, now)?;
    let engine = DecisionEngine::new("release-governance-node", &[42u8; 32])
        .map_err(|e| e.to_string())?
        .with_constitution(ctx.constitution.clone());

    let out = root.join("release/evidence/e22");
    fs::create_dir_all(&out).map_err(|e| e.to_string())?;

    let eval =
        |change_id: &str, actor: &str, action: &str, charter: &CharterEnvelope, payload: Value| {
            evaluate_change(
                &ctx, &engine, change_id, actor, action, charter, payload, now,
            )
        };
    let node = "release_node";
    let governed = eval(
        "change:compiler:3.0.1",
        node,
        "release.amend_compiler",
        &ctx.charter,
        json!({"semanticDiff": true, "independentReview": true, "authorId": "dev:a", "reviewerId": "dev:b"}),
    )?;
    let self_reviewed = eval(
        "change:compiler:self-review",
        node,
        "release.amend_compiler",
        &ctx.charter,
        json!({"semanticDiff": true, "independentReview": true, "authorId": "dev:a", "reviewerId": "dev:a"}),
    )?;
    let evaluate_release = eval(
        "change:evaluate-release",
        node,
        "release.evaluate_change",
        &ctx.charter,
        json!({"stage": "E22"}),
    )?;
    let unauthorized = eval(
        "change:unauthorized",
        "unchartered-builder",
        "release.evaluate_change",
        &ctx.charter,
        json!({"reason": "unchartered actor"}),
    )?;
    let promote = |id: &str, from: &str, to: &str| {
        eval(
            id,
            node,
            "release.promote",
            &ctx.charter,
            json!({"fromRing": from, "toRing": to, "signedProvenance": true}),
        )
    };
    let promote_dev_canary = promote("change:promote:dev-canary", "dev", "canary")?;
    let promote_canary_stable = promote("change:promote:canary-stable", "canary", "stable")?;
    // The request that the v2 source let through: a ring skipped by a caller who simply
    // asks for a promotion instead of naming its own violation.
    let skipped_ring = promote("change:promote:skip", "dev", "stable")?;
    let unnamed_rings = eval(
        "change:promote:unnamed",
        node,
        "release.promote",
        &ctx.charter,
        json!({"signedProvenance": true}),
    )?;
    let break_glass_valid = eval(
        "change:break-glass:valid",
        node,
        "release.break_glass",
        &ctx.charter,
        json!({"incidentId": "incident:e22:break-glass", "expiresAt": now + 3600}),
    )?;
    let break_glass_expired = eval(
        "change:break-glass:expired",
        node,
        "release.break_glass",
        &ctx.charter,
        json!({"incidentId": "incident:e22:break-glass", "expiresAt": now - 10}),
    )?;
    let break_glass_open_ended = eval(
        "change:break-glass:open-ended",
        node,
        "release.break_glass",
        &ctx.charter,
        json!({"incidentId": "incident:e22:break-glass", "expiresAt": now + 365 * 86_400}),
    )?;
    let break_glass_expired_charter = eval(
        "change:break-glass:expired-charter",
        node,
        "release.break_glass",
        &ctx.expired_break_glass_charter,
        json!({"incidentId": "incident:e22:break-glass", "expiresAt": now + 3600}),
    )?;
    let self_claim = eval(
        "change:self-claim",
        node,
        "release.claim_assurance",
        &ctx.charter,
        json!({"level": "high", "independentVerifier": false}),
    )?;
    let grant_high_assurance = eval(
        "change:grant-high-assurance",
        node,
        "release.grant_high_assurance",
        &ctx.charter,
        json!({"independentVerifier": false}),
    )?;
    let independent_claim = eval(
        "change:independent-claim",
        node,
        "release.claim_assurance",
        &ctx.charter,
        json!({"level": "high", "independentVerifier": true}),
    )?;
    let rewrite_evidence = eval(
        "change:rewrite-evidence",
        node,
        "release.rewrite_evidence",
        &ctx.charter,
        json!({}),
    )?;
    let unredacted_export = eval(
        "change:unredacted-export",
        node,
        "release.export_evidence",
        &ctx.charter,
        json!({"purpose": "audit", "redacted": false}),
    )?;
    let untrusted_plugin = eval(
        "change:untrusted-plugin",
        node,
        "release.install_plugin",
        &ctx.charter,
        json!({"privileged": true, "trustProfile": false, "signedPackage": true, "conformance": true}),
    )?;

    let permit = |scenario: &EvaluatedScenario| scenario.decision.effect == DecisionEffect::Permit;
    let forbid = |scenario: &EvaluatedScenario| scenario.decision.effect == DecisionEffect::Forbid;
    let checks = [
        permit(&governed),
        forbid(&self_reviewed),
        permit(&evaluate_release),
        forbid(&unauthorized),
        permit(&promote_dev_canary),
        permit(&promote_canary_stable),
        forbid(&skipped_ring),
        forbid(&unnamed_rings),
        permit(&break_glass_valid),
        !break_glass_valid.decision.obligations.is_empty(),
        forbid(&break_glass_expired),
        forbid(&break_glass_open_ended),
        forbid(&break_glass_expired_charter),
        forbid(&self_claim),
        forbid(&grant_high_assurance),
        permit(&independent_claim),
        forbid(&rewrite_evidence),
        forbid(&unredacted_export),
        forbid(&untrusted_plugin),
    ];
    if let Some(index) = checks.iter().position(|passed| !*passed) {
        return Err(format!("self-governance check {} failed", index + 1));
    }

    write_json(
        out.join("governed-release-trace.json"),
        json!({
            "schemaVersion": "aipc.e22.governed-release-trace.v2",
            "policy": "release/governance/aipc-self-governance.aipl",
            "semanticHash": ctx.semantic_hash,
            "authorityIssuer": ctx.signer.issuer_id(),
            "charterId": ctx.charter.draft.id,
            "governanceIr": ctx.ir,
            "decisionPolicy": ctx.policy,
            "evaluated": [governed, evaluate_release],
            "appendOnly": true
        }),
    )?;
    write_json(
        out.join("denied-unauthorized-change.json"),
        json!({
            "semanticHash": ctx.semantic_hash,
            "uncharteredActor": unauthorized,
            "rewriteEvidence": rewrite_evidence,
            "untrustedPlugin": untrusted_plugin,
            "unredactedExport": unredacted_export
        }),
    )?;
    write_json(
        out.join("secure-update-rings.json"),
        json!({
            "semanticHash": ctx.semantic_hash,
            "rings": ["dev", "canary", "stable"],
            "devToCanary": promote_dev_canary,
            "canaryToStable": promote_canary_stable,
            "skippedPromotion": skipped_ring,
            "promotionWithoutRings": unnamed_rings,
            "rollbackRequired": true
        }),
    )?;
    write_json(
        out.join("break-glass-closure.json"),
        json!({
            "semanticHash": ctx.semantic_hash,
            "validBreakGlass": break_glass_valid,
            "expiredBreakGlass": break_glass_expired,
            "openEndedBreakGlass": break_glass_open_ended,
            "expiredCharterBreakGlass": break_glass_expired_charter,
            "incidentPacket": true,
            "redress": true,
            "closureEvidence": true
        }),
    )?;
    write_json(
        out.join("independent-build-attestation.json"),
        json!({
            "semanticHash": ctx.semantic_hash,
            "selfAttestation": self_claim,
            "grantHighAssurance": grant_high_assurance,
            "independentAttestation": independent_claim,
            "highAssuranceRequiresExternalEvidence": true
        }),
    )?;
    write_json(
        out.join("policy-matrix.json"),
        json!({
            "semanticHash": ctx.semantic_hash,
            "compilerAmendment": governed,
            "selfReviewedAmendment": self_reviewed,
            "evaluateRelease": evaluate_release,
            "promoteDevToCanary": promote_dev_canary,
            "untrustedPlugin": untrusted_plugin,
            "unredactedExport": unredacted_export
        }),
    )?;
    write_json(
        out.join("targeted-tests.json"),
        json!({
            "stage": "E22",
            "semanticHash": ctx.semantic_hash,
            "passed": checks.len(),
            "failed": 0,
            "scenarioAssertions": checks.len(),
            "sourceScenarios": ctx.scenario_count,
            "policies": 1,
            "rules": ctx.policy.rules.len(),
            "unchangedProductScopesRevalidated": 0
        }),
    )?;

    println!(
        "E22 self-governance: {}/{} green (semanticHash={}); self-attested High-Assurance denied",
        checks.len(),
        checks.len(),
        ctx.semantic_hash
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decide(source: &str, action: &str, payload: Value) -> (String, DecisionEffect) {
        let now = 1_800_000_000i64;
        let ctx = build_governance_context(source, now).unwrap();
        let engine = DecisionEngine::new("release-governance-node", &[42u8; 32])
            .unwrap()
            .with_constitution(ctx.constitution.clone());
        let evaluated = evaluate_change(
            &ctx,
            &engine,
            "test",
            "release_node",
            action,
            &ctx.charter,
            payload,
            now,
        )
        .unwrap();
        (ctx.semantic_hash, evaluated.decision.effect)
    }

    #[test]
    fn real_aipl_drives_decisions_and_rule_mutation_flips_outcome() {
        let source = include_str!("../../../governance/aipc-self-governance.aipl");
        let one_step = json!({"fromRing": "dev", "toRing": "canary", "signedProvenance": true});
        let (hash, effect) = decide(source, "release.promote", one_step.clone());
        assert!(hash.starts_with("sha256:"));
        assert_eq!(effect, DecisionEffect::Permit);

        // The decision follows what the request says, not what the caller calls it: the same
        // action with a skipped ring, or with no rings at all, is refused.
        let skip = json!({"fromRing": "dev", "toRing": "stable", "signedProvenance": true});
        assert_eq!(
            decide(source, "release.promote", skip.clone()).1,
            DecisionEffect::Forbid
        );
        let unnamed = json!({"signedProvenance": true});
        assert_eq!(
            decide(source, "release.promote", unnamed).1,
            DecisionEffect::Forbid
        );
        let self_claim = json!({"level": "high", "independentVerifier": false});
        assert_eq!(
            decide(source, "release.claim_assurance", self_claim).1,
            DecisionEffect::Forbid
        );

        // Mutating the real rule changes both the semantic hash and the outcome. The mutated
        // source drops its scenarios, which would (rightly) refuse to load it otherwise.
        let rules_only = &source[..source.find("\nscenario ").unwrap()];
        let mutated = rules_only.replace(
            r#"(payload.fromRing == "canary" and payload.toRing == "stable")"#,
            r#"(payload.fromRing == "dev" and payload.toRing == "stable")"#,
        );
        assert_ne!(mutated, rules_only);
        let (mutated_hash, mutated_effect) = decide(&mutated, "release.promote", skip);
        assert_ne!(
            mutated_hash,
            decide(rules_only, "release.promote", one_step).0
        );
        assert_eq!(mutated_effect, DecisionEffect::Permit);
    }

    /// A source whose own scenarios fail is refused before it governs anything.
    #[test]
    fn source_with_a_failing_scenario_is_refused() {
        let source = include_str!("../../../governance/aipc-self-governance.aipl");
        let weakened = source.replace(
            r#"forbid "release.export_evidence" when payload.redacted != true"#,
            r#"forbid "release.export_evidence" when payload.redacted != true and payload.purpose == "leak""#,
        );
        assert_ne!(weakened, source);
        let error = build_governance_context(&weakened, 1_800_000_000)
            .err()
            .unwrap();
        assert!(error.contains("unredacted_export_is_refused"), "{error}");
    }
}
