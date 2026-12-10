//! Evidence ledger, attestations, claims, proof bundles and measurement.

use super::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EvidenceAppendInput {
    pub(crate) evidence_id: String,
    pub(crate) evidence_type: EvidenceType,
    pub(crate) subject_id: String,
    pub(crate) claim_ids: Vec<String>,
    pub(crate) producer_id: String,
    pub(crate) producer_role: ProducerRole,
    pub(crate) observed_at_epoch: i64,
    pub(crate) expires_at_epoch: Option<i64>,
    pub(crate) incident_ids: Vec<String>,
    pub(crate) payload: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EvidenceCollectInput {
    pub(crate) evidence_id: String,
    pub(crate) subject_id: String,
    pub(crate) claim_ids: Vec<String>,
    pub(crate) observed_at_epoch: i64,
    pub(crate) expires_at_epoch: Option<i64>,
    pub(crate) incident_ids: Vec<String>,
    pub(crate) payload: Value,
}

pub(crate) fn collect_evidence<B: NodeBackend + ?Sized>(
    backend: &B,
    collector_id: &str,
    input: EvidenceCollectInput,
) -> Result<LedgerEntry, String> {
    let collector = ReferenceIndependentCollector {
        id: collector_id.into(),
    };
    let ledger = backend
        .evidence_ledger()
        .map_err(|error| error.to_string())?;
    let mut envelope = collector
        .collect(
            &input.subject_id,
            input.claim_ids,
            input.payload,
            input.observed_at_epoch,
            ledger.entries.len() as u64 + 1,
            ledger
                .entries
                .last()
                .map(|entry| entry.entry_sha256.clone()),
        )
        .map_err(|error| error.to_string())?;
    envelope.evidence_id = input.evidence_id;
    envelope.expires_at_epoch = input.expires_at_epoch;
    envelope.incident_ids = input.incident_ids;
    envelope.artifact = Some(store_evidence_artifact(
        &envelope.payload_sha256,
        &envelope.payload,
    )?);
    backend
        .append_evidence(envelope)
        .map_err(|error| error.to_string())
}

pub(crate) fn append_evidence_input<B: NodeBackend + ?Sized>(
    backend: &B,
    input: EvidenceAppendInput,
) -> Result<LedgerEntry, String> {
    let mut envelope = EvidenceEnvelope::issue(
        input.evidence_id,
        input.evidence_type,
        input.subject_id,
        input.claim_ids,
        input.producer_id,
        input.producer_role,
        input.observed_at_epoch,
        now_epoch(),
        input.expires_at_epoch,
        input.incident_ids,
        input.payload,
        None,
        0,
        None,
    )
    .map_err(|error| error.to_string())?;
    envelope.artifact = Some(store_evidence_artifact(
        &envelope.payload_sha256,
        &envelope.payload,
    )?);
    backend
        .append_evidence(envelope)
        .map_err(|error| error.to_string())
}

pub(crate) fn store_evidence_artifact(
    payload_sha256: &str,
    payload: &Value,
) -> Result<ArtifactRef, String> {
    let root = evidence_artifact_root()?;
    fs::create_dir_all(&root).map_err(|error| error.to_string())?;
    let path = root.join(format!("{payload_sha256}.evidence.json"));
    let bytes = serde_json::to_vec(payload).map_err(|error| error.to_string())?;
    if path.exists() {
        let existing = fs::read(&path).map_err(|error| error.to_string())?;
        if existing != bytes {
            return Err("content-addressed evidence artifact mismatch".into());
        }
    } else {
        let temporary = path.with_extension("tmp");
        fs::write(&temporary, &bytes).map_err(|error| error.to_string())?;
        fs::rename(&temporary, &path).map_err(|error| error.to_string())?;
    }
    Ok(ArtifactRef {
        sha256: payload_sha256.into(),
        media_type: "application/json".into(),
        storage_path: path.to_string_lossy().replace('\\', "/"),
        byte_length: bytes.len() as u64,
    })
}

pub(crate) fn verify_and_persist_attestation_by_id<B: NodeBackend + ?Sized>(
    backend: &B,
    attestation: AttestationEnvelope,
) -> Result<AttestationEnvelope, String> {
    let entry = backend
        .fetch_evidence(&attestation.evidence_id)
        .map_err(|error| error.to_string())?
        .ok_or("evidence is not registered")?;
    verify_and_persist_attestation(backend, &entry, attestation)
}

pub(crate) fn verify_and_persist_attestation<B: NodeBackend + ?Sized>(
    backend: &B,
    entry: &LedgerEntry,
    attestation: AttestationEnvelope,
) -> Result<AttestationEnvelope, String> {
    if attestation
        .signature_scheme
        .trim()
        .to_ascii_lowercase()
        .starts_with("hmac")
        || attestation.signatures.is_empty()
    {
        return Err(
            "symmetric HMAC attestations are forbidden; provide external asymmetric signatures"
                .into(),
        );
    }
    if attestation.verifier_id == entry.envelope.producer_id {
        return Err("independent verifier cannot attest own evidence".into());
    }
    attestation
        .verify_asymmetric(&entry.envelope, backend.verifier_trust(), now_epoch())
        .map_err(|error| error.to_string())?;
    backend
        .persist_attestation(&attestation)
        .map_err(|error| error.to_string())?;
    Ok(attestation)
}

pub(crate) fn evaluate_registered_claim<B: NodeBackend + ?Sized>(
    backend: &B,
    id: &str,
) -> Result<ClaimRecord, String> {
    let claim = backend
        .fetch_claim(id)
        .map_err(|error| error.to_string())?
        .ok_or("claim is not registered")?;
    let ledger = backend
        .evidence_ledger()
        .map_err(|error| error.to_string())?;
    let attestations = backend.attestations().map_err(|error| error.to_string())?;
    let evaluated = evaluate_claim(
        &claim,
        &ledger.entries,
        &attestations,
        backend.verifier_trust(),
        now_epoch(),
    );
    backend
        .persist_claim(&evaluated)
        .map_err(|error| error.to_string())?;
    Ok(evaluated)
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProofBundleApiOutput {
    pub(crate) bundle: ProofBundle,
    pub(crate) verification: aipc_evidence::ProofBundleVerification,
}

pub(crate) fn build_and_verify_bundle<B: NodeBackend + ?Sized>(
    backend: &B,
    claim_id: &str,
) -> Result<ProofBundleApiOutput, String> {
    let claim = backend
        .fetch_claim(claim_id)
        .map_err(|error| error.to_string())?
        .ok_or("claim is not registered")?;
    let ledger = backend
        .evidence_ledger()
        .map_err(|error| error.to_string())?;
    let verification = ledger.verify();
    let head = verification.head_sha256.ok_or("evidence ledger is empty")?;
    let bundle = ProofBundle {
        schema_version: "aipc.proof-bundle.v2".into(),
        bundle_id: format!("bundle:{claim_id}"),
        claim,
        entries: ledger.entries,
        attestations: backend.attestations().map_err(|error| error.to_string())?,
        ledger_head_sha256: head,
    };
    let proof = verify_proof_bundle_with_anchor(
        &bundle,
        backend.verifier_trust(),
        backend.ledger_anchor(),
        now_epoch(),
        &evidence_artifact_root()?,
    );
    backend
        .persist_proof_bundle(&bundle, &proof)
        .map_err(|error| error.to_string())?;
    Ok(ProofBundleApiOutput {
        bundle,
        verification: proof,
    })
}

pub(crate) fn verify_bundle_command(path: Option<&str>) -> Result<(), String> {
    let bundle: ProofBundle = match path {
        Some(path) => {
            let bytes = fs::read(path).map_err(|error| format!("{path}: {error}"))?;
            serde_json::from_slice(&bytes).map_err(|error| format!("{path}: {error}"))?
        }
        None => read_stdin_json()?,
    };
    let verifier_trust_path = std::env::var("AIPC_VERIFIER_TRUST_FILE")
        .map_err(|_| "AIPC_VERIFIER_TRUST_FILE is required".to_owned())?;
    let verifier_trust = aipc_node_core::load_verifier_trust(Path::new(&verifier_trust_path))
        .map_err(|error| error.to_string())?;
    let anchor = match (
        std::env::var("AIPC_LEDGER_ANCHOR_FILE")
            .ok()
            .filter(|v| !v.trim().is_empty()),
        std::env::var("AIPC_CHECKPOINT_TRUST_FILE")
            .ok()
            .filter(|v| !v.trim().is_empty()),
    ) {
        (None, None) => None,
        (Some(anchor_path), Some(trust_path)) => Some((
            aipc_node_core::load_ledger_anchor(Path::new(&anchor_path))
                .map_err(|error| error.to_string())?,
            aipc_node_core::load_verifier_trust(Path::new(&trust_path))
                .map_err(|error| error.to_string())?,
        )),
        _ => {
            return Err(
                "AIPC_LEDGER_ANCHOR_FILE and AIPC_CHECKPOINT_TRUST_FILE must both be set together"
                    .into(),
            );
        }
    };
    let now = std::env::var("AIPC_EVIDENCE_VERIFY_AT_EPOCH")
        .ok()
        .and_then(|value| value.parse::<i64>().ok())
        .unwrap_or_else(now_epoch);
    let artifact_root = evidence_artifact_root()?;
    let verification = verify_proof_bundle_with_anchor(
        &bundle,
        &verifier_trust,
        anchor.as_ref().map(|(cp, tr)| (cp, tr)),
        now,
        &artifact_root,
    );
    print_json(&json!({
        "ok": verification.valid,
        "bundleId": bundle.bundle_id,
        "verification": verification
    }));
    if !verification.valid {
        return Err("proof bundle verification failed".into());
    }
    Ok(())
}

pub(crate) fn evidence_artifact_root() -> Result<std::path::PathBuf, String> {
    if let Ok(path) = std::env::var("AIPC_EVIDENCE_ARTIFACT_ROOT") {
        if !path.trim().is_empty() {
            return Ok(std::path::PathBuf::from(path));
        }
    }
    Ok(aipc_node_core::resolve_data_dir().join("evidence-artifacts"))
}

pub(crate) fn evaluate_measurement<B: NodeBackend + ?Sized>(
    backend: &B,
    request: MeasurementRequest,
) -> Result<MeasureReport, String> {
    for event in &request.events {
        backend
            .persist_telemetry(event)
            .map_err(|error| error.to_string())?;
    }
    let report = MeasurementEngine
        .evaluate(&request)
        .map_err(|error| error.to_string())?;
    backend
        .persist_measure_report(&report)
        .map_err(|error| error.to_string())?;
    Ok(report)
}

pub(crate) fn register_assurance_binding<B: NodeBackend + ?Sized>(
    backend: &B,
    binding: &AssuranceMeasureBinding,
) -> Result<(), String> {
    if binding.schema_version != "aipc.assurance-measure-binding.v2"
        || binding.assurance_id.trim().is_empty()
        || binding.claim_ids.is_empty()
        || binding.measure_ids.is_empty()
        || binding.measurement_window_seconds == 0
        || binding.thresholds.is_empty()
        || binding.evidence_source_ids.is_empty()
        || binding.action_on_failure.is_empty()
        || binding.source_identity.source_id.trim().is_empty()
        || binding.source_identity.start_offset >= binding.source_identity.end_offset
    {
        return Err("invalid AIPL assurance measurement binding".into());
    }
    backend
        .persist_assurance_measure_binding(binding)
        .map_err(|error| error.to_string())
}
