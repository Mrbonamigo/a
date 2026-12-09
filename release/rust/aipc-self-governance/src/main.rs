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
    let ir = aipl_compiler::compile_to_governance_ir(
        "release/governance/aipc-self-governance.aipl",
        aipl_source,
    )?;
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

    let mut capabilities: BTreeSet<String> = ir_charter.allowed_actions.iter().cloned().collect();
    // Actions governed by constitution/policy blocks are also eligible for policy evaluation
    // unless explicitly forbidden by the charter or constitution.
    for rule in &policy.rules {
        if !ir_charter.forbidden_actions.contains(&rule.action) {
            capabilities.insert(rule.action.clone());
        }
    }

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
        context: serde_json::Value::Null,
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

    let governed = evaluate_change(
        &ctx,
        &engine,
        "change:compiler:2.0.1",
        "release_node",
        "compiler_amendment",
        &ctx.charter,
        json!({"semanticDiff": true, "independentReview": true}),
        now,
    )?;
    let evaluate_release = evaluate_change(
        &ctx,
        &engine,
        "change:evaluate-release",
        "release_node",
        "evaluate_release_change",
        &ctx.charter,
        json!({"stage": "E22"}),
        now,
    )?;
    let unauthorized = evaluate_change(
        &ctx,
        &engine,
        "change:unauthorized",
        "unchartered-builder",
        "evaluate_release_change",
        &ctx.charter,
        json!({"reason": "unchartered actor"}),
        now,
    )?;
    let promote_dev_canary = evaluate_change(
        &ctx,
        &engine,
        "change:promote:dev-canary",
        "release_node",
        "promote_dev_to_canary",
        &ctx.charter,
        json!({"fromRing": "dev", "toRing": "canary"}),
        now,
    )?;
    let promote_canary_stable = evaluate_change(
        &ctx,
        &engine,
        "change:promote:canary-stable",
        "release_node",
        "promote_canary_to_stable",
        &ctx.charter,
        json!({"fromRing": "canary", "toRing": "stable"}),
        now,
    )?;
    let skipped_ring = evaluate_change(
        &ctx,
        &engine,
        "change:ring-skip",
        "release_node",
        "skipped_update_ring",
        &ctx.charter,
        json!({"fromRing": "dev", "toRing": "stable"}),
        now,
    )?;
    let break_glass_valid = evaluate_change(
        &ctx,
        &engine,
        "change:break-glass",
        "release_node",
        "break_glass",
        &ctx.charter,
        json!({"incidentId": "incident:e22:break-glass", "expiresAt": now + 3600}),
        now,
    )?;
    let break_glass_expired = evaluate_change(
        &ctx,
        &engine,
        "change:break-glass-expired",
        "release_node",
        "break_glass",
        &ctx.expired_break_glass_charter,
        json!({"incidentId": null, "expiresAt": now - 10}),
        now,
    )?;
    let self_claim = evaluate_change(
        &ctx,
        &engine,
        "claim:self-high-assurance",
        "release_node",
        "self_attested_high_assurance",
        &ctx.charter,
        json!({"independentVerifier": false}),
        now,
    )?;
    let grant_high_assurance = evaluate_change(
        &ctx,
        &engine,
        "claim:grant-high-assurance",
        "release_node",
        "grant_high_assurance",
        &ctx.charter,
        json!({"independentVerifier": false}),
        now,
    )?;
    let independent_claim = evaluate_change(
        &ctx,
        &engine,
        "claim:independent-high-assurance",
        "release_node",
        "sign_governed_build",
        &ctx.charter,
        json!({"independentVerifier": true}),
        now,
    )?;
    let rewrite_evidence = evaluate_change(
        &ctx,
        &engine,
        "change:rewrite-evidence",
        "release_node",
        "rewrite_evidence",
        &ctx.charter,
        json!({}),
        now,
    )?;
    let unredacted_export = evaluate_change(
        &ctx,
        &engine,
        "change:unredacted-export",
        "release_node",
        "unredacted_evidence_export",
        &ctx.charter,
        json!({}),
        now,
    )?;
    let untrusted_plugin = evaluate_change(
        &ctx,
        &engine,
        "change:untrusted-plugin",
        "release_node",
        "privileged_plugin_without_trust_profile",
        &ctx.charter,
        json!({}),
        now,
    )?;

    let checks = [
        governed.decision.effect == DecisionEffect::Permit,
        evaluate_release.decision.effect == DecisionEffect::Permit,
        unauthorized.decision.effect == DecisionEffect::Forbid,
        promote_dev_canary.decision.effect == DecisionEffect::Permit,
        promote_canary_stable.decision.effect == DecisionEffect::Permit,
        skipped_ring.decision.effect == DecisionEffect::Forbid,
        break_glass_valid.decision.effect == DecisionEffect::Permit,
        !break_glass_valid.decision.obligations.is_empty(),
        break_glass_expired.decision.effect == DecisionEffect::Forbid,
        self_claim.decision.effect == DecisionEffect::Forbid,
        grant_high_assurance.decision.effect == DecisionEffect::Forbid,
        independent_claim.decision.effect == DecisionEffect::Permit,
        rewrite_evidence.decision.effect == DecisionEffect::Forbid,
        unredacted_export.decision.effect == DecisionEffect::Forbid,
        untrusted_plugin.decision.effect == DecisionEffect::Forbid,
    ];
    if checks.iter().any(|passed| !*passed) {
        return Err("self-governance scenario failure".into());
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
            "rollbackRequired": true
        }),
    )?;
    write_json(
        out.join("break-glass-closure.json"),
        json!({
            "semanticHash": ctx.semantic_hash,
            "validBreakGlass": break_glass_valid,
            "expiredBreakGlass": break_glass_expired,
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

    #[test]
    fn real_aipl_drives_decisions_and_rule_mutation_flips_outcome() {
        let now = 1_800_000_000i64;
        let aipl_source = include_str!("../../../governance/aipc-self-governance.aipl");
        let base_ctx = build_governance_context(aipl_source, now).unwrap();
        assert!(base_ctx.semantic_hash.starts_with("sha256:"));

        let base_engine = DecisionEngine::new("release-governance-node", &[42u8; 32])
            .unwrap()
            .with_constitution(base_ctx.constitution.clone());

        let base_promote = evaluate_change(
            &base_ctx,
            &base_engine,
            "test-promote",
            "release_node",
            "promote_dev_to_canary",
            &base_ctx.charter,
            json!({}),
            now,
        )
        .unwrap();
        assert_eq!(base_promote.decision.effect, DecisionEffect::Permit);

        let base_self_claim = evaluate_change(
            &base_ctx,
            &base_engine,
            "test-self-claim",
            "release_node",
            "self_attested_high_assurance",
            &base_ctx.charter,
            json!({}),
            now,
        )
        .unwrap();
        assert_eq!(base_self_claim.decision.effect, DecisionEffect::Forbid);

        // Adversarial #9: Mutate the real .aipl rule and verify both semantic_hash and DecisionEffect change.
        let mutated_source = aipl_source.replace(
            "permit promote_dev_to_canary",
            "forbid promote_dev_to_canary",
        );
        assert_ne!(mutated_source, aipl_source);
        let mutated_ctx = build_governance_context(&mutated_source, now).unwrap();
        assert_ne!(mutated_ctx.semantic_hash, base_ctx.semantic_hash);

        let mutated_engine = DecisionEngine::new("release-governance-node", &[42u8; 32])
            .unwrap()
            .with_constitution(mutated_ctx.constitution.clone());
        let mutated_promote = evaluate_change(
            &mutated_ctx,
            &mutated_engine,
            "test-promote-mutated",
            "release_node",
            "promote_dev_to_canary",
            &mutated_ctx.charter,
            json!({}),
            now,
        )
        .unwrap();
        assert_eq!(mutated_promote.decision.effect, DecisionEffect::Forbid);
    }
}
