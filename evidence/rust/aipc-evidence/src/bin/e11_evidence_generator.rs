use std::{env, fs, path::PathBuf};

use aipc_crypto::sha256_digest;
use aipc_evidence::{
    ArtifactRef, ClaimCriticality, ClaimRecord, ClaimRequirement, ClaimState, EvidenceEnvelope,
    EvidenceError, EvidenceLedger, EvidenceType, ProducerRole, ProofBundle, VerifierKind,
    VerifierSigner, VerifierTrustStore, evaluate_claim, verify_proof_bundle_with_anchor,
};
use serde::Serialize;
use serde_json::{Value, json};

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let output = env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("release/evidence/e11"));
    fs::create_dir_all(&output).map_err(text)?;
    let artifact_root = output.join("generated-artifacts");
    fs::create_dir_all(&artifact_root).map_err(text)?;

    let independent = VerifierSigner::generate_ecdsa_p384(
        "vk-independent-e11",
        "reference-independent-verifier",
        "reference-observer-v1",
        VerifierKind::Independent,
    );
    let custody = VerifierSigner::generate_ecdsa_p384(
        "ck-e11",
        "reference-checkpoint-custody",
        "checkpoint-custody-v1",
        VerifierKind::Independent,
    );
    let self_signer = VerifierSigner::generate_ecdsa_p384(
        "vk-self-e11",
        "self-enforcement",
        "reference-observer-v1",
        VerifierKind::EnforcementSelf,
    );
    let incompatible_signer = VerifierSigner::generate_ecdsa_p384(
        "vk-incompatible-e11",
        "independent-incompatible",
        "incompatible-observer-v1",
        VerifierKind::Independent,
    );

    let trust = VerifierTrustStore::default()
        .with_key(independent.trusted_key())
        .with_key(self_signer.trusted_key())
        .with_key(incompatible_signer.trusted_key());
    let custody_trust = VerifierTrustStore::default().with_key(custody.trusted_key());

    let payload = json!({"observed": true, "source": "independent-fixture"});
    let payload_bytes = serde_json::to_vec(&payload).map_err(text)?;
    let artifact_hash = sha256_digest(&payload_bytes);
    let artifact_path = artifact_root.join(format!("{artifact_hash}.json"));
    fs::write(&artifact_path, &payload_bytes).map_err(text)?;
    let artifact = ArtifactRef {
        sha256: artifact_hash,
        media_type: "application/json".into(),
        storage_path: artifact_path.to_string_lossy().replace('\\', "/"),
        byte_length: payload_bytes.len() as u64,
    };

    let mut ledger = EvidenceLedger::default();
    let observed = 100_i64;
    ledger
        .append(envelope(
            "evidence:verified",
            "subject:verified",
            "claim:verified",
            EvidenceType::IndependentObservation,
            "reference-independent-collector",
            ProducerRole::IndependentCollector,
            observed,
            Some(artifact),
            payload,
        )?)
        .map_err(text)?;
    let attestation = independent
        .issue_attestation(
            "attestation:verified",
            &ledger.entries[0].envelope,
            105,
            500,
        )
        .map_err(text)?;
    let checkpoint = custody.issue_checkpoint(&ledger, 110).map_err(text)?;

    let base_claim = claim("claim:verified", "subject:verified", vec![]);
    let verified = evaluate_claim(
        &base_claim,
        &ledger.entries,
        std::slice::from_ref(&attestation),
        &trust,
        120,
    );
    let mut limited_input = base_claim.clone();
    limited_input.limitations = vec!["reference fixture covers one observer".into()];
    let limited = evaluate_claim(
        &limited_input,
        &ledger.entries,
        std::slice::from_ref(&attestation),
        &trust,
        120,
    );
    let stale = evaluate_claim(
        &base_claim,
        &ledger.entries,
        std::slice::from_ref(&attestation),
        &trust,
        1000,
    );
    let unproven = evaluate_claim(&base_claim, &[], &[], &trust, 120);

    let mut invalid_entries = ledger.entries.clone();
    invalid_entries[0].envelope.payload = json!({"observed": false});
    let invalidated = evaluate_claim(
        &base_claim,
        &invalid_entries,
        std::slice::from_ref(&attestation),
        &trust,
        120,
    );

    let mut self_ledger = EvidenceLedger::default();
    self_ledger
        .append(envelope(
            "evidence:self",
            "subject:self",
            "claim:self",
            EvidenceType::IndependentObservation,
            "self-enforcement",
            ProducerRole::EnforcementComponent,
            observed,
            None,
            json!({"observed": true}),
        )?)
        .map_err(text)?;
    let self_attestation = self_signer
        .issue_attestation(
            "attestation:self",
            &self_ledger.entries[0].envelope,
            105,
            500,
        )
        .map_err(text)?;
    let self_rejected = evaluate_claim(
        &claim("claim:self", "subject:self", vec![]),
        &self_ledger.entries,
        &[self_attestation],
        &trust,
        120,
    );

    let incompatible_attestation = incompatible_signer
        .issue_attestation(
            "attestation:incompatible",
            &ledger.entries[0].envelope,
            105,
            500,
        )
        .map_err(text)?;
    let incompatible = evaluate_claim(
        &base_claim,
        &ledger.entries,
        &[incompatible_attestation],
        &trust,
        120,
    );

    let bundle = ProofBundle {
        schema_version: "aipc.proof-bundle.v2".into(),
        bundle_id: "bundle:e11-library-fixture".into(),
        claim: verified.clone(),
        entries: ledger.entries.clone(),
        attestations: vec![attestation],
        ledger_head_sha256: ledger
            .verify()
            .head_sha256
            .ok_or("fixture ledger unexpectedly empty")?,
    };
    let valid_bundle = verify_proof_bundle_with_anchor(
        &bundle,
        &trust,
        Some((&checkpoint, &custody_trust)),
        120,
        &artifact_root,
    );
    fs::write(&artifact_path, b"corrupted fixture copy").map_err(text)?;
    let corrupt_artifact = verify_proof_bundle_with_anchor(
        &bundle,
        &trust,
        Some((&checkpoint, &custody_trust)),
        120,
        &artifact_root,
    );
    fs::write(&artifact_path, &payload_bytes).map_err(text)?;
    let restored_bundle = verify_proof_bundle_with_anchor(
        &bundle,
        &trust,
        Some((&checkpoint, &custody_trust)),
        120,
        &artifact_root,
    );

    let adversarial_ledger = three_entry_ledger()?;
    let good_chain = adversarial_ledger.verify();
    let adv_checkpoint = custody
        .issue_checkpoint(&adversarial_ledger, 150)
        .map_err(text)?;
    let mut full_rewrite = EvidenceLedger::default();
    for index in 1..=3 {
        full_rewrite
            .append(envelope(
                &format!("evidence:rewritten:{index}"),
                "subject:chain",
                "claim:chain",
                EvidenceType::IncidentRecord,
                "incident-responder",
                ProducerRole::IncidentResponder,
                100 + index,
                None,
                json!({"index": index}),
            )?)
            .map_err(text)?;
    }
    let anchor_divergence_rejected = matches!(
        full_rewrite.verify_against_anchor(&adv_checkpoint, &custody_trust),
        Err(EvidenceError::AnchorDivergence)
    );

    let mut tampered_chain = adversarial_ledger.clone();
    tampered_chain.entries[1].envelope.payload = json!({"index": 999});
    let tampered = tampered_chain.verify();
    let mut missing_chain = adversarial_ledger.clone();
    missing_chain.entries.remove(1);
    let missing = missing_chain.verify();
    let mut reordered_chain = adversarial_ledger.clone();
    reordered_chain.entries.swap(0, 1);
    let reordered = reordered_chain.verify();

    write_json(output.join("library-proof-bundle.json"), &bundle)?;
    write_json(
        output.join("proof-bundle-verification.json"),
        &json!({
            "schemaVersion": "aipc.e11.proof-bundle-verification.v1",
            "validBeforeTamper": valid_bundle,
            "corruptArtifactRejected": !corrupt_artifact.valid,
            "corruptArtifactVerification": corrupt_artifact,
            "restoredAuthoritativeArtifactValid": restored_bundle.valid
        }),
    )?;
    write_json(
        output.join("claim-state-examples.json"),
        &json!({
            "schemaVersion": "aipc.e11.claim-state-examples.v1",
            "verified": verified,
            "unprovenMissing": unproven,
            "stale": stale,
            "invalidatedTampered": invalidated,
            "limited": limited,
            "selfVerifierRejected": self_rejected,
            "incompatibleVerifierRejected": incompatible
        }),
    )?;
    write_json(
        output.join("ledger-adversarial-verification.json"),
        &json!({
            "schemaVersion": "aipc.e11.ledger-adversarial.v1",
            "good": good_chain,
            "tampered": tampered,
            "missing": missing,
            "reordered": reordered,
            "anchorDivergenceRejected": anchor_divergence_rejected
        }),
    )?;

    let gate = verified.state == ClaimState::Verified
        && unproven.state == ClaimState::Unproven
        && stale.state == ClaimState::Stale
        && invalidated.state == ClaimState::Invalidated
        && limited.state == ClaimState::Limited
        && self_rejected.state != ClaimState::Verified
        && incompatible.state != ClaimState::Verified
        && valid_bundle.valid
        && valid_bundle.anchor_valid == Some(true)
        && !corrupt_artifact.valid
        && restored_bundle.valid
        && good_chain.valid
        && !tampered.valid
        && !missing.valid
        && !reordered.valid
        && anchor_divergence_rejected;
    println!(
        "{}",
        serde_json::to_string(&json!({"ok": gate, "outputDirectory": output})).map_err(text)?
    );
    if !gate {
        return Err("E11 generated-evidence gate failed".into());
    }
    Ok(())
}

fn claim(id: &str, subject: &str, limitations: Vec<String>) -> ClaimRecord {
    ClaimRecord {
        schema_version: "aipc.claim.v2".into(),
        claim_id: id.into(),
        statement: "Critical control has fresh independently verified evidence".into(),
        subject_id: subject.into(),
        criticality: ClaimCriticality::Critical,
        requirements: vec![ClaimRequirement {
            evidence_type: EvidenceType::IndependentObservation,
            maximum_age_seconds: 60,
            compatible_verifier_types: vec!["reference-observer-v1".into()],
            independent_verifier_required: true,
            minimum_count: 1,
        }],
        evidence_ids: vec![],
        incident_ids: vec!["incident:e11-fixture".into()],
        state: ClaimState::Unproven,
        proof_gaps: vec![],
        limitations,
        evaluated_at_epoch: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn envelope(
    id: &str,
    subject: &str,
    claim_id: &str,
    evidence_type: EvidenceType,
    producer_id: &str,
    producer_role: ProducerRole,
    observed_at: i64,
    artifact: Option<ArtifactRef>,
    payload: Value,
) -> Result<EvidenceEnvelope, String> {
    EvidenceEnvelope::issue(
        id,
        evidence_type,
        subject,
        vec![claim_id.into()],
        producer_id,
        producer_role,
        observed_at,
        observed_at,
        Some(observed_at + 400),
        vec!["incident:e11-fixture".into()],
        payload,
        artifact,
        0,
        None,
    )
    .map_err(text)
}

fn three_entry_ledger() -> Result<EvidenceLedger, String> {
    let mut ledger = EvidenceLedger::default();
    for index in 1..=3 {
        ledger
            .append(envelope(
                &format!("evidence:chain:{index}"),
                "subject:chain",
                "claim:chain",
                EvidenceType::IncidentRecord,
                "incident-responder",
                ProducerRole::IncidentResponder,
                100 + index,
                None,
                json!({"index": index}),
            )?)
            .map_err(text)?;
    }
    Ok(ledger)
}

fn write_json(path: PathBuf, value: &impl Serialize) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(value).map_err(text)?;
    fs::write(path, bytes).map_err(text)
}

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}
