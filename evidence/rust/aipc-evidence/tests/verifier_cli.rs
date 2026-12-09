use std::{fs, path::PathBuf, process::Command};

use aipc_evidence::{
    AttestationEnvelope, ClaimCriticality, ClaimRecord, ClaimRequirement, ClaimState,
    EvidenceEnvelope, EvidenceLedger, EvidenceType, LedgerCheckpoint, ProducerRole, ProofBundle,
    VerifierTrustStore, evaluate_claim,
};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("aipc-verifier-cli-{name}-{}", std::process::id()));
    if dir.exists() {
        fs::remove_dir_all(&dir).unwrap();
    }
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn aipc_verifier_cli_keygen_export_trust_attest_and_checkpoint_work_end_to_end() {
    let dir = temp_dir("e2e");
    let bin = env!("CARGO_BIN_EXE_aipc-verifier");

    let verifier_key_path = dir.join("verifier-key.json");
    let custody_key_path = dir.join("custody-key.json");
    let verifier_trust_path = dir.join("verifier-trust.json");
    let custody_trust_path = dir.join("custody-trust.json");
    let evidence_path = dir.join("evidence.json");
    let attestation_path = dir.join("attestation.json");
    let ledger_path = dir.join("ledger.json");
    let checkpoint_path = dir.join("checkpoint.json");

    // 1. keygen must never expose secretScalarHex on stdout.
    let keygen_out = Command::new(bin)
        .args([
            "keygen",
            "--key-id",
            "vk-cli-1",
            "--verifier-id",
            "external-verifier",
            "--verifier-type",
            "reference-observer-v1",
            "--kind",
            "independent",
            "--out",
            verifier_key_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        keygen_out.status.success(),
        "{}",
        String::from_utf8_lossy(&keygen_out.stderr)
    );
    let keygen_stdout = String::from_utf8(keygen_out.stdout).unwrap();
    assert!(!keygen_stdout.contains("secretScalarHex"));
    assert!(!keygen_stdout.contains("secretHex"));

    let custody_out = Command::new(bin)
        .args([
            "keygen",
            "--key-id",
            "ck-cli-1",
            "--verifier-id",
            "external-custody",
            "--verifier-type",
            "checkpoint-custody-v1",
            "--kind",
            "independent",
            "--out",
            custody_key_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(custody_out.status.success());

    // 2. export-trust strips private keys cleanly.
    let export_out = Command::new(bin)
        .args([
            "export-trust",
            "--key-file",
            verifier_key_path.to_str().unwrap(),
            "--out",
            verifier_trust_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(export_out.status.success());
    let trust_raw = fs::read_to_string(&verifier_trust_path).unwrap();
    assert!(!trust_raw.contains("secretScalarHex"));
    assert!(!trust_raw.contains("secretHex"));
    let verifier_trust: VerifierTrustStore = serde_json::from_str(&trust_raw).unwrap();
    assert!(
        verifier_trust
            .required_algs
            .iter()
            .any(|a| a == "ml-dsa-65")
    );
    assert!(
        verifier_trust
            .required_algs
            .iter()
            .any(|a| a == "ecdsa-p384-sha384")
    );
    verifier_trust.validate_public_only().unwrap();

    let export_custody = Command::new(bin)
        .args([
            "export-trust",
            "--key-file",
            custody_key_path.to_str().unwrap(),
            "--out",
            custody_trust_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(export_custody.status.success());
    let custody_trust: VerifierTrustStore =
        serde_json::from_slice(&fs::read(&custody_trust_path).unwrap()).unwrap();

    // 3. attest externally against an evidence entry.
    let mut ledger = EvidenceLedger::default();
    let evidence = EvidenceEnvelope::issue(
        "ev-cli-1",
        EvidenceType::IndependentObservation,
        "subject-cli",
        vec!["claim-cli".into()],
        "external-collector",
        ProducerRole::IndependentCollector,
        100,
        100,
        None,
        vec![],
        serde_json::json!({"ok": true}),
        None,
        0,
        None,
    )
    .unwrap();
    ledger.append(evidence.clone()).unwrap();
    fs::write(
        &evidence_path,
        serde_json::to_vec_pretty(&evidence).unwrap(),
    )
    .unwrap();
    fs::write(&ledger_path, serde_json::to_vec_pretty(&ledger).unwrap()).unwrap();

    let attest_out = Command::new(bin)
        .args([
            "attest",
            "--key-file",
            verifier_key_path.to_str().unwrap(),
            "--evidence",
            evidence_path.to_str().unwrap(),
            "--attestation-id",
            "att-cli-1",
            "--issued-at",
            "105",
            "--expires-at",
            "500",
            "--out",
            attestation_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        attest_out.status.success(),
        "{}",
        String::from_utf8_lossy(&attest_out.stderr)
    );
    let attestation: AttestationEnvelope =
        serde_json::from_slice(&fs::read(&attestation_path).unwrap()).unwrap();

    let claim = ClaimRecord {
        schema_version: "aipc.claim.v2".into(),
        claim_id: "claim-cli".into(),
        statement: "CLI attested claim".into(),
        subject_id: "subject-cli".into(),
        criticality: ClaimCriticality::Critical,
        requirements: vec![ClaimRequirement {
            evidence_type: EvidenceType::IndependentObservation,
            maximum_age_seconds: 60,
            compatible_verifier_types: vec!["reference-observer-v1".into()],
            independent_verifier_required: true,
            minimum_count: 1,
        }],
        evidence_ids: vec![],
        incident_ids: vec![],
        state: ClaimState::Unproven,
        proof_gaps: vec![],
        limitations: vec![],
        evaluated_at_epoch: None,
    };
    let evaluated = evaluate_claim(
        &claim,
        &ledger.entries,
        &[attestation.clone()],
        &verifier_trust,
        120,
    );
    assert_eq!(evaluated.state, ClaimState::Verified);

    // 4. checkpoint externally & verify anchor (including ProofBundle as ledger input).
    let bundle = ProofBundle {
        schema_version: "aipc.proof-bundle.v2".into(),
        bundle_id: "bundle-cli".into(),
        claim: evaluated,
        entries: ledger.entries.clone(),
        attestations: vec![attestation],
        ledger_head_sha256: ledger.verify().head_sha256.unwrap(),
    };
    let bundle_path = dir.join("bundle.json");
    fs::write(&bundle_path, serde_json::to_vec_pretty(&bundle).unwrap()).unwrap();

    let cp_out = Command::new(bin)
        .args([
            "checkpoint",
            "--key-file",
            custody_key_path.to_str().unwrap(),
            "--ledger",
            bundle_path.to_str().unwrap(),
            "--issued-at",
            "130",
            "--out",
            checkpoint_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        cp_out.status.success(),
        "{}",
        String::from_utf8_lossy(&cp_out.stderr)
    );
    let checkpoint: LedgerCheckpoint =
        serde_json::from_slice(&fs::read(&checkpoint_path).unwrap()).unwrap();
    assert!(
        ledger
            .verify_against_anchor(&checkpoint, &custody_trust)
            .is_ok()
    );

    fs::remove_dir_all(&dir).unwrap();
}
