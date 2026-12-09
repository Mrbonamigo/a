use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use aipc_crypto::{constant_time_eq, hmac_sha256, sha256_digest};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub mod signing;
pub use signing::*;

pub const EVIDENCE_PROTOCOL_VERSION: &str = "aipc.evidence.v2";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceType {
    DecisionProof,
    EnforcementReceipt,
    IndependentObservation,
    ApprovalRecord,
    CompensationRecord,
    IncidentRecord,
    ArtifactIntegrity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProducerRole {
    DecisionEngine,
    EnforcementComponent,
    IndependentCollector,
    HumanApprover,
    IncidentResponder,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactRef {
    pub sha256: String,
    pub media_type: String,
    pub storage_path: String,
    pub byte_length: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceEnvelope {
    pub schema_version: String,
    pub evidence_id: String,
    pub evidence_type: EvidenceType,
    pub subject_id: String,
    pub claim_ids: Vec<String>,
    pub producer_id: String,
    pub producer_role: ProducerRole,
    pub observed_at_epoch: i64,
    pub collected_at_epoch: i64,
    pub expires_at_epoch: Option<i64>,
    pub incident_ids: Vec<String>,
    pub payload: Value,
    pub payload_sha256: String,
    pub artifact: Option<ArtifactRef>,
    pub sequence: u64,
    pub previous_entry_sha256: Option<String>,
}

impl EvidenceEnvelope {
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        evidence_id: impl Into<String>,
        evidence_type: EvidenceType,
        subject_id: impl Into<String>,
        claim_ids: Vec<String>,
        producer_id: impl Into<String>,
        producer_role: ProducerRole,
        observed_at_epoch: i64,
        collected_at_epoch: i64,
        expires_at_epoch: Option<i64>,
        incident_ids: Vec<String>,
        payload: Value,
        artifact: Option<ArtifactRef>,
        sequence: u64,
        previous_entry_sha256: Option<String>,
    ) -> Result<Self, EvidenceError> {
        let payload_sha256 = sha256_digest(&serde_json::to_vec(&payload).map_err(serialization)?);
        Ok(Self {
            schema_version: EVIDENCE_PROTOCOL_VERSION.into(),
            evidence_id: evidence_id.into(),
            evidence_type,
            subject_id: subject_id.into(),
            claim_ids,
            producer_id: producer_id.into(),
            producer_role,
            observed_at_epoch,
            collected_at_epoch,
            expires_at_epoch,
            incident_ids,
            payload,
            payload_sha256,
            artifact,
            sequence,
            previous_entry_sha256,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LedgerEntry {
    pub envelope: EvidenceEnvelope,
    pub entry_sha256: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceLedger {
    pub entries: Vec<LedgerEntry>,
}

impl EvidenceLedger {
    pub fn append(
        &mut self,
        mut envelope: EvidenceEnvelope,
    ) -> Result<&LedgerEntry, EvidenceError> {
        envelope.sequence = self.entries.len() as u64 + 1;
        envelope.previous_entry_sha256 =
            self.entries.last().map(|entry| entry.entry_sha256.clone());
        validate_payload(&envelope)?;
        let entry_sha256 = entry_digest(&envelope)?;
        self.entries.push(LedgerEntry {
            envelope,
            entry_sha256,
        });
        Ok(self.entries.last().expect("entry was appended"))
    }

    pub fn verify(&self) -> LedgerVerification {
        let mut issues = Vec::new();
        let mut previous = None;
        for (index, entry) in self.entries.iter().enumerate() {
            let expected_sequence = index as u64 + 1;
            if entry.envelope.sequence != expected_sequence {
                issues.push(format!(
                    "AIPC-EVIDENCE-SEQUENCE:{}",
                    entry.envelope.evidence_id
                ));
            }
            if entry.envelope.previous_entry_sha256 != previous {
                issues.push(format!(
                    "AIPC-EVIDENCE-CHAIN:{}",
                    entry.envelope.evidence_id
                ));
            }
            if validate_payload(&entry.envelope).is_err() {
                issues.push(format!(
                    "AIPC-EVIDENCE-PAYLOAD-TAMPER:{}",
                    entry.envelope.evidence_id
                ));
            }
            if entry_digest(&entry.envelope).ok().as_deref() != Some(&entry.entry_sha256) {
                issues.push(format!(
                    "AIPC-EVIDENCE-ENTRY-TAMPER:{}",
                    entry.envelope.evidence_id
                ));
            }
            previous = Some(entry.entry_sha256.clone());
        }
        LedgerVerification {
            valid: issues.is_empty(),
            entry_count: self.entries.len(),
            head_sha256: previous,
            issues,
        }
    }

    pub fn verify_against_anchor(
        &self,
        anchor: &LedgerCheckpoint,
        trust: &VerifierTrustStore,
    ) -> Result<LedgerVerification, EvidenceError> {
        anchor.verify(trust)?;
        let verification = self.verify();
        if !verification.valid {
            return Err(EvidenceError::AnchorInvalid(verification.issues.join(",")));
        }
        if anchor.sequence == 0 || anchor.entry_count < anchor.sequence as usize {
            return Err(EvidenceError::AnchorInvalid(
                "invalid checkpoint sequence or entryCount".into(),
            ));
        }
        if self.entries.len() < anchor.entry_count
            || (anchor.sequence as usize) > self.entries.len()
        {
            return Err(EvidenceError::AnchorTruncated);
        }
        let anchored_entry = &self.entries[(anchor.sequence - 1) as usize];
        if anchored_entry.entry_sha256 != anchor.head_sha256 {
            return Err(EvidenceError::AnchorDivergence);
        }
        Ok(verification)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LedgerVerification {
    pub valid: bool,
    pub entry_count: usize,
    pub head_sha256: Option<String>,
    pub issues: Vec<String>,
}

pub trait IndependentCollector {
    fn collector_id(&self) -> &str;
    fn collect(
        &self,
        subject_id: &str,
        claim_ids: Vec<String>,
        payload: Value,
        observed_at_epoch: i64,
        sequence: u64,
        previous: Option<String>,
    ) -> Result<EvidenceEnvelope, EvidenceError>;
}

pub struct ReferenceIndependentCollector {
    pub id: String,
}
impl IndependentCollector for ReferenceIndependentCollector {
    fn collector_id(&self) -> &str {
        &self.id
    }
    fn collect(
        &self,
        subject_id: &str,
        claim_ids: Vec<String>,
        payload: Value,
        observed_at_epoch: i64,
        sequence: u64,
        previous: Option<String>,
    ) -> Result<EvidenceEnvelope, EvidenceError> {
        EvidenceEnvelope::issue(
            format!("observation:{subject_id}:{sequence}"),
            EvidenceType::IndependentObservation,
            subject_id,
            claim_ids,
            self.id.clone(),
            ProducerRole::IndependentCollector,
            observed_at_epoch,
            observed_at_epoch,
            None,
            vec![],
            payload,
            None,
            sequence,
            previous,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifierKind {
    Independent,
    EnforcementSelf,
    Internal,
}

#[derive(Debug, Clone)]
pub struct VerifierDefinition {
    pub id: String,
    pub verifier_type: String,
    pub kind: VerifierKind,
    pub supported_evidence_types: BTreeSet<EvidenceType>,
    pub verification_key: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestationEnvelope {
    pub schema_version: String,
    pub attestation_id: String,
    pub evidence_id: String,
    pub evidence_payload_sha256: String,
    pub verifier_id: String,
    pub verifier_type: String,
    pub issued_at_epoch: i64,
    pub expires_at_epoch: i64,
    #[serde(default)]
    pub signature_scheme: String,
    #[serde(default)]
    pub signature: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<AttestationSignature>,
}

impl AttestationEnvelope {
    pub fn issue(
        id: &str,
        evidence: &EvidenceEnvelope,
        verifier: &VerifierDefinition,
        issued: i64,
        expires: i64,
    ) -> Result<Self, EvidenceError> {
        if !verifier
            .supported_evidence_types
            .contains(&evidence.evidence_type)
        {
            return Err(EvidenceError::IncompatibleVerifier);
        }
        let mut value = Self {
            schema_version: "aipc.attestation.v2".into(),
            attestation_id: id.into(),
            evidence_id: evidence.evidence_id.clone(),
            evidence_payload_sha256: evidence.payload_sha256.clone(),
            verifier_id: verifier.id.clone(),
            verifier_type: verifier.verifier_type.clone(),
            issued_at_epoch: issued,
            expires_at_epoch: expires,
            signature_scheme: "hmac-sha256-v1".into(),
            signature: String::new(),
            signatures: Vec::new(),
        };
        value.signature = attestation_signature(&value, &verifier.verification_key)?;
        Ok(value)
    }
    pub fn verify(
        &self,
        evidence: &EvidenceEnvelope,
        verifier: &VerifierDefinition,
        now: i64,
    ) -> Result<(), EvidenceError> {
        if self.evidence_id != evidence.evidence_id
            || self.evidence_payload_sha256 != evidence.payload_sha256
        {
            return Err(EvidenceError::AttestationSubjectMismatch);
        }
        if self.verifier_id != verifier.id
            || self.verifier_type != verifier.verifier_type
            || !verifier
                .supported_evidence_types
                .contains(&evidence.evidence_type)
        {
            return Err(EvidenceError::IncompatibleVerifier);
        }
        if now >= self.expires_at_epoch {
            return Err(EvidenceError::Stale);
        }
        if !constant_time_eq(
            &self.signature,
            &attestation_signature(self, &verifier.verification_key)?,
        ) {
            return Err(EvidenceError::InvalidSignature);
        }
        Ok(())
    }

    pub fn verify_asymmetric(
        &self,
        evidence: &EvidenceEnvelope,
        trust: &VerifierTrustStore,
        now: i64,
    ) -> Result<TrustedVerifierKey, EvidenceError> {
        if self.schema_version != "aipc.attestation.v2" {
            return Err(EvidenceError::InvalidSignature);
        }
        if is_hmac_alg(&self.signature_scheme) {
            return Err(EvidenceError::SymmetricSchemeForbidden);
        }
        validate_payload(evidence)?;
        if self.evidence_id != evidence.evidence_id
            || self.evidence_payload_sha256 != evidence.payload_sha256
        {
            return Err(EvidenceError::AttestationSubjectMismatch);
        }
        if self.expires_at_epoch <= self.issued_at_epoch || now >= self.expires_at_epoch {
            return Err(EvidenceError::Stale);
        }
        verify_signatures_for_signer(
            &self.verifier_id,
            Some(&self.verifier_type),
            &self.signatures,
            trust,
            |alg, key_id| attestation_signing_message(self, alg, key_id),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimCriticality {
    Standard,
    Critical,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimState {
    Unproven,
    Verified,
    Stale,
    Invalidated,
    Limited,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimRequirement {
    pub evidence_type: EvidenceType,
    pub maximum_age_seconds: u64,
    pub compatible_verifier_types: Vec<String>,
    pub independent_verifier_required: bool,
    pub minimum_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProofGap {
    pub requirement_index: usize,
    pub code: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimRecord {
    pub schema_version: String,
    pub claim_id: String,
    pub statement: String,
    pub subject_id: String,
    pub criticality: ClaimCriticality,
    pub requirements: Vec<ClaimRequirement>,
    pub evidence_ids: Vec<String>,
    pub incident_ids: Vec<String>,
    pub state: ClaimState,
    pub proof_gaps: Vec<ProofGap>,
    pub limitations: Vec<String>,
    pub evaluated_at_epoch: Option<i64>,
}

pub fn evaluate_claim(
    claim: &ClaimRecord,
    entries: &[LedgerEntry],
    attestations: &[AttestationEnvelope],
    trust: &VerifierTrustStore,
    now: i64,
) -> ClaimRecord {
    evaluate_claim_with_internal_verifiers(
        claim,
        entries,
        attestations,
        trust,
        &BTreeMap::new(),
        now,
    )
}

pub fn evaluate_claim_with_internal_verifiers(
    claim: &ClaimRecord,
    entries: &[LedgerEntry],
    attestations: &[AttestationEnvelope],
    trust: &VerifierTrustStore,
    internal_verifiers: &BTreeMap<String, VerifierDefinition>,
    now: i64,
) -> ClaimRecord {
    let mut output = claim.clone();
    output.proof_gaps.clear();
    output.evidence_ids.clear();
    output.evaluated_at_epoch = Some(now);
    let mut stale_seen = false;
    let mut invalid_seen = false;
    for (index, requirement) in claim.requirements.iter().enumerate() {
        let mut accepted = 0;
        for entry in entries.iter().filter(|entry| {
            entry.envelope.subject_id == claim.subject_id
                && entry.envelope.evidence_type == requirement.evidence_type
        }) {
            if validate_payload(&entry.envelope).is_err()
                || entry_digest(&entry.envelope).ok().as_deref() != Some(&entry.entry_sha256)
            {
                invalid_seen = true;
                continue;
            }
            let age = now.saturating_sub(entry.envelope.observed_at_epoch) as u64;
            if age > requirement.maximum_age_seconds
                || entry
                    .envelope
                    .expires_at_epoch
                    .is_some_and(|expiry| now >= expiry)
            {
                stale_seen = true;
                continue;
            }
            let mut compatible = false;
            for attestation in attestations
                .iter()
                .filter(|item| item.evidence_id == entry.envelope.evidence_id)
            {
                if requirement.independent_verifier_required {
                    if is_hmac_alg(&attestation.signature_scheme)
                        || attestation.signatures.is_empty()
                    {
                        continue;
                    }
                    let Ok(key) = attestation.verify_asymmetric(&entry.envelope, trust, now) else {
                        continue;
                    };
                    if key.kind != VerifierKind::Independent
                        || !requirement
                            .compatible_verifier_types
                            .contains(&key.verifier_type)
                        || key.verifier_id == entry.envelope.producer_id
                        || (entry.envelope.producer_role == ProducerRole::EnforcementComponent
                            && key.kind == VerifierKind::EnforcementSelf)
                    {
                        continue;
                    }
                    compatible = true;
                    break;
                } else {
                    if let Ok(key) = attestation.verify_asymmetric(&entry.envelope, trust, now) {
                        if requirement
                            .compatible_verifier_types
                            .contains(&key.verifier_type)
                        {
                            compatible = true;
                            break;
                        }
                    }
                    if !attestation.signature.is_empty() {
                        if let Some(verifier) = internal_verifiers.get(&attestation.verifier_id) {
                            if verifier.kind != VerifierKind::Independent
                                && requirement
                                    .compatible_verifier_types
                                    .contains(&verifier.verifier_type)
                                && attestation.verify(&entry.envelope, verifier, now).is_ok()
                            {
                                compatible = true;
                                break;
                            }
                        }
                    }
                }
            }
            if compatible {
                accepted += 1;
                output.evidence_ids.push(entry.envelope.evidence_id.clone());
            }
        }
        if accepted < requirement.minimum_count {
            output.proof_gaps.push(ProofGap {
                requirement_index: index,
                code: if invalid_seen {
                    "AIPC-CLAIM-EVIDENCE-INVALID"
                } else if stale_seen {
                    "AIPC-CLAIM-EVIDENCE-STALE"
                } else {
                    "AIPC-CLAIM-PROOF-GAP"
                }
                .into(),
                detail: format!(
                    "required {}, accepted {} typed fresh compatible evidence item(s)",
                    requirement.minimum_count, accepted
                ),
            });
        }
    }
    output.evidence_ids.sort();
    output.evidence_ids.dedup();
    output.state = if output.proof_gaps.is_empty() {
        if output.limitations.is_empty() {
            ClaimState::Verified
        } else {
            ClaimState::Limited
        }
    } else if invalid_seen {
        ClaimState::Invalidated
    } else if stale_seen {
        ClaimState::Stale
    } else {
        ClaimState::Unproven
    };
    output
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProofBundle {
    pub schema_version: String,
    pub bundle_id: String,
    pub claim: ClaimRecord,
    pub entries: Vec<LedgerEntry>,
    pub attestations: Vec<AttestationEnvelope>,
    pub ledger_head_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProofBundleVerification {
    pub valid: bool,
    pub claim_state: ClaimState,
    pub ledger_valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_valid: Option<bool>,
    pub artifact_failures: Vec<String>,
    pub issues: Vec<String>,
}

pub fn verify_proof_bundle(
    bundle: &ProofBundle,
    trust: &VerifierTrustStore,
    now: i64,
    artifact_root: &Path,
) -> ProofBundleVerification {
    verify_proof_bundle_with_anchor(bundle, trust, None, now, artifact_root)
}

pub fn verify_proof_bundle_with_anchor(
    bundle: &ProofBundle,
    trust: &VerifierTrustStore,
    anchor: Option<(&LedgerCheckpoint, &VerifierTrustStore)>,
    now: i64,
    artifact_root: &Path,
) -> ProofBundleVerification {
    let ledger = EvidenceLedger {
        entries: bundle.entries.clone(),
    };
    let ledger_result = ledger.verify();
    let mut artifact_failures = Vec::new();
    for entry in &bundle.entries {
        if let Some(artifact) = &entry.envelope.artifact {
            if verify_artifact(artifact, artifact_root).is_err() {
                artifact_failures.push(entry.envelope.evidence_id.clone());
            }
        }
    }
    let claim = evaluate_claim(
        &bundle.claim,
        &bundle.entries,
        &bundle.attestations,
        trust,
        now,
    );
    let head_matches = ledger_result.head_sha256.as_deref() == Some(&bundle.ledger_head_sha256);
    let mut issues = ledger_result.issues;
    if !head_matches {
        issues.push("AIPC-EVIDENCE-BUNDLE-HEAD-MISMATCH".into());
    }
    if !artifact_failures.is_empty() {
        issues.push("AIPC-EVIDENCE-ARTIFACT-INTEGRITY".into());
    }
    let anchor_valid = match anchor {
        Some((checkpoint, checkpoint_trust)) => {
            match ledger.verify_against_anchor(checkpoint, checkpoint_trust) {
                Ok(_) => Some(true),
                Err(error) => {
                    let code = match error {
                        EvidenceError::AnchorDivergence => "AIPC-EVIDENCE-ANCHOR-DIVERGENCE",
                        EvidenceError::AnchorTruncated => "AIPC-EVIDENCE-ANCHOR-TRUNCATED",
                        EvidenceError::InvalidSignature
                        | EvidenceError::SymmetricSchemeForbidden
                        | EvidenceError::IncompatibleVerifier => "AIPC-EVIDENCE-ANCHOR-SIGNATURE",
                        _ => "AIPC-EVIDENCE-ANCHOR-INVALID",
                    };
                    issues.push(code.into());
                    Some(false)
                }
            }
        }
        None => None,
    };
    let valid = ledger_result.valid
        && head_matches
        && artifact_failures.is_empty()
        && anchor_valid.unwrap_or(true)
        && claim.state == ClaimState::Verified;
    ProofBundleVerification {
        valid,
        claim_state: claim.state,
        ledger_valid: ledger_result.valid,
        anchor_valid,
        artifact_failures,
        issues,
    }
}

pub fn verify_artifact(reference: &ArtifactRef, root: &Path) -> Result<(), EvidenceError> {
    let root = root.canonicalize().map_err(io_error)?;
    let path = Path::new(&reference.storage_path)
        .canonicalize()
        .map_err(io_error)?;
    if !path.starts_with(&root) {
        return Err(EvidenceError::ArtifactOutsideRoot);
    }
    let bytes = fs::read(path).map_err(io_error)?;
    if bytes.len() as u64 != reference.byte_length || sha256_digest(&bytes) != reference.sha256 {
        return Err(EvidenceError::ArtifactIntegrity);
    }
    Ok(())
}

pub(crate) fn validate_payload(envelope: &EvidenceEnvelope) -> Result<(), EvidenceError> {
    let bytes = serde_json::to_vec(&envelope.payload).map_err(serialization)?;
    if sha256_digest(&bytes) != envelope.payload_sha256 {
        return Err(EvidenceError::PayloadIntegrity);
    }
    Ok(())
}
fn entry_digest(envelope: &EvidenceEnvelope) -> Result<String, EvidenceError> {
    Ok(sha256_digest(
        &serde_json::to_vec(envelope).map_err(serialization)?,
    ))
}
fn attestation_signature(value: &AttestationEnvelope, key: &[u8]) -> Result<String, EvidenceError> {
    let mut unsigned = value.clone();
    unsigned.signature.clear();
    unsigned.signatures.clear();
    Ok(hmac_sha256(
        key,
        &serde_json::to_vec(&unsigned).map_err(serialization)?,
    ))
}
fn serialization(error: serde_json::Error) -> EvidenceError {
    EvidenceError::Serialization(error.to_string())
}
fn io_error(error: std::io::Error) -> EvidenceError {
    EvidenceError::Io(error.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceError {
    Serialization(String),
    Io(String),
    PayloadIntegrity,
    ArtifactIntegrity,
    ArtifactOutsideRoot,
    IncompatibleVerifier,
    AttestationSubjectMismatch,
    InvalidSignature,
    Stale,
    SymmetricSchemeForbidden,
    SelfAttestationForbidden,
    Crypto(String),
    AnchorInvalid(String),
    AnchorTruncated,
    AnchorDivergence,
}
impl std::fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for EvidenceError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn independent_signers() -> [VerifierSigner; 2] {
        [
            VerifierSigner::ecdsa_p384(
                "vk-1",
                "independent",
                "reference-observer-v1",
                VerifierKind::Independent,
                &[11u8; 48],
            )
            .unwrap(),
            VerifierSigner::ml_dsa_65(
                "vk-1",
                "independent",
                "reference-observer-v1",
                VerifierKind::Independent,
                &[11u8; 32],
            )
            .unwrap(),
        ]
    }

    fn independent_trust() -> VerifierTrustStore {
        VerifierTrustStore::default()
            .with_keys(independent_signers().iter().map(|s| s.trusted_key()))
    }

    fn issue_independent_att(
        id: &str,
        env: &EvidenceEnvelope,
        issued: i64,
        expires: i64,
    ) -> AttestationEnvelope {
        let signers = independent_signers();
        let refs: Vec<&VerifierSigner> = signers.iter().collect();
        issue_hybrid_attestation(&refs, id, env, issued, expires).unwrap()
    }

    fn self_signer() -> VerifierSigner {
        VerifierSigner::ecdsa_p384(
            "vk-self",
            "enforcement",
            "reference-observer-v1",
            VerifierKind::EnforcementSelf,
            &[12u8; 48],
        )
        .unwrap()
    }

    fn envelope(id: &str, kind: EvidenceType, time: i64) -> EvidenceEnvelope {
        EvidenceEnvelope::issue(
            id,
            kind,
            "critical-control",
            vec!["claim".into()],
            "enforcement",
            ProducerRole::EnforcementComponent,
            time,
            time,
            None,
            vec!["incident-1".into()],
            serde_json::json!({"observed":true}),
            None,
            0,
            None,
        )
        .unwrap()
    }

    fn claim() -> ClaimRecord {
        ClaimRecord {
            schema_version: "aipc.claim.v2".into(),
            claim_id: "claim".into(),
            statement: "Critical control was enforced".into(),
            subject_id: "critical-control".into(),
            criticality: ClaimCriticality::Critical,
            requirements: vec![ClaimRequirement {
                evidence_type: EvidenceType::IndependentObservation,
                maximum_age_seconds: 60,
                compatible_verifier_types: vec!["reference-observer-v1".into()],
                independent_verifier_required: true,
                minimum_count: 1,
            }],
            evidence_ids: vec![],
            incident_ids: vec!["incident-1".into()],
            state: ClaimState::Unproven,
            proof_gaps: vec![],
            limitations: vec![],
            evaluated_at_epoch: None,
        }
    }

    #[test]
    fn append_only_chain_detects_tamper_missing_and_reorder() {
        let mut ledger = EvidenceLedger::default();
        ledger
            .append(envelope("one", EvidenceType::DecisionProof, 100))
            .unwrap();
        ledger
            .append(envelope("two", EvidenceType::EnforcementReceipt, 101))
            .unwrap();
        ledger
            .append(envelope("three", EvidenceType::IndependentObservation, 102))
            .unwrap();
        assert!(ledger.verify().valid);
        let mut tampered = ledger.clone();
        tampered.entries[1].envelope.payload = serde_json::json!({"observed":false});
        assert!(!tampered.verify().valid);
        let mut missing = ledger.clone();
        missing.entries.remove(1);
        assert!(!missing.verify().valid);
        let mut reordered = ledger;
        reordered.entries.swap(0, 1);
        assert!(!reordered.verify().valid);
    }

    #[test]
    fn critical_claim_needs_typed_fresh_independent_evidence() {
        let mut ledger = EvidenceLedger::default();
        let collector = ReferenceIndependentCollector {
            id: "collector".into(),
        };
        let evidence = collector
            .collect(
                "critical-control",
                vec!["claim".into()],
                serde_json::json!({"observed":true}),
                100,
                0,
                None,
            )
            .unwrap();
        let entry = ledger.append(evidence).unwrap().clone();
        let trust = independent_trust();
        let attestation = issue_independent_att("att", &entry.envelope, 101, 200);
        let result = evaluate_claim(&claim(), &ledger.entries, &[attestation], &trust, 120);
        assert_eq!(result.state, ClaimState::Verified);
    }

    #[test]
    fn stale_evidence_never_becomes_verified() {
        let mut ledger = EvidenceLedger::default();
        let entry = ledger
            .append(envelope("old", EvidenceType::IndependentObservation, 1))
            .unwrap()
            .clone();
        let trust = independent_trust();
        let attestation = issue_independent_att("att", &entry.envelope, 2, 1000);
        let result = evaluate_claim(&claim(), &ledger.entries, &[attestation], &trust, 100);
        assert_eq!(result.state, ClaimState::Stale);
    }

    #[test]
    fn enforcement_cannot_be_sole_verifier() {
        let mut ledger = EvidenceLedger::default();
        let entry = ledger
            .append(envelope("self", EvidenceType::IndependentObservation, 100))
            .unwrap()
            .clone();
        let signer = self_signer();
        let trust = VerifierTrustStore::default().with_key(signer.trusted_key());
        let attestation = signer
            .issue_attestation("att", &entry.envelope, 101, 200)
            .unwrap();
        let result = evaluate_claim(&claim(), &ledger.entries, &[attestation], &trust, 120);
        assert_eq!(result.state, ClaimState::Unproven);
    }

    #[test]
    fn incompatible_verifier_leaves_proof_gap() {
        let mut ledger = EvidenceLedger::default();
        let entry = ledger
            .append(envelope("obs", EvidenceType::IndependentObservation, 100))
            .unwrap()
            .clone();
        let wrong_type_signer = VerifierSigner::ecdsa_p384(
            "vk-wrong",
            "other",
            "incompatible-observer-v1",
            VerifierKind::Independent,
            &[13u8; 48],
        )
        .unwrap();
        let trust = VerifierTrustStore::default().with_key(wrong_type_signer.trusted_key());
        let attestation = wrong_type_signer
            .issue_attestation("att", &entry.envelope, 101, 200)
            .unwrap();
        assert_eq!(
            evaluate_claim(&claim(), &ledger.entries, &[attestation], &trust, 120).state,
            ClaimState::Unproven
        );
    }

    #[test]
    fn adversarial_critical_claim_rejects_hmac_untrusted_and_self_attestation() {
        let mut ledger = EvidenceLedger::default();
        let entry = ledger
            .append(envelope(
                "obs-adv",
                EvidenceType::IndependentObservation,
                100,
            ))
            .unwrap()
            .clone();

        // 1. Symmetric HMAC attestation — even if registered in `internal_verifiers` as Independent —
        // must NEVER satisfy `independent_verifier_required: true`.
        let hmac_verifier = VerifierDefinition {
            id: "independent-hmac".into(),
            verifier_type: "reference-observer-v1".into(),
            kind: VerifierKind::Independent,
            supported_evidence_types: BTreeSet::from([EvidenceType::IndependentObservation]),
            verification_key: b"independent-verifier-key-32-byte".to_vec(),
        };
        let hmac_att =
            AttestationEnvelope::issue("att-hmac", &entry.envelope, &hmac_verifier, 101, 200)
                .unwrap();
        let internal = BTreeMap::from([(hmac_verifier.id.clone(), hmac_verifier)]);

        let trust = independent_trust();

        let hmac_result = evaluate_claim_with_internal_verifiers(
            &claim(),
            &ledger.entries,
            &[hmac_att],
            &trust,
            &internal,
            120,
        );
        assert_eq!(hmac_result.state, ClaimState::Unproven);

        // 2. Untrusted P-384 + ML-DSA-65 key is rejected.
        let untrusted_p384 = VerifierSigner::ecdsa_p384(
            "vk-rogue",
            "independent",
            "reference-observer-v1",
            VerifierKind::Independent,
            &[99u8; 48],
        )
        .unwrap();
        let untrusted_mldsa = VerifierSigner::ml_dsa_65(
            "vk-rogue",
            "independent",
            "reference-observer-v1",
            VerifierKind::Independent,
            &[99u8; 32],
        )
        .unwrap();
        let rogue_att = issue_hybrid_attestation(
            &[&untrusted_p384, &untrusted_mldsa],
            "att-rogue",
            &entry.envelope,
            101,
            200,
        )
        .unwrap();
        assert_eq!(
            evaluate_claim(&claim(), &ledger.entries, &[rogue_att], &trust, 120).state,
            ClaimState::Unproven
        );

        // 3. Default AND-logic over required_algs rejects when ML-DSA-65 is stripped.
        let valid_att = issue_independent_att("att-valid", &entry.envelope, 101, 200);
        let mut stripped_att = valid_att.clone();
        stripped_att
            .signatures
            .retain(|sig| sig.alg != ALG_ML_DSA_65);
        assert_eq!(
            evaluate_claim(&claim(), &ledger.entries, &[stripped_att], &trust, 120).state,
            ClaimState::Unproven
        );

        let strict_trust = independent_trust()
            .with_required_algs(vec![ALG_ECDSA_P384_SHA384.into(), ALG_ML_DSA_65.into()]);
        assert_eq!(
            evaluate_claim(
                &claim(),
                &ledger.entries,
                std::slice::from_ref(&valid_att),
                &strict_trust,
                120
            )
            .state,
            ClaimState::Verified
        );

        // 4. Self-attestation (verifier_id == producer_id) is forbidden even with Independent kind.
        let self_id_signer = VerifierSigner::ecdsa_p384(
            "vk-same",
            "enforcement",
            "reference-observer-v1",
            VerifierKind::Independent,
            &[21u8; 48],
        )
        .unwrap();
        assert_eq!(
            self_id_signer.issue_attestation("att-self", &entry.envelope, 101, 200),
            Err(EvidenceError::SelfAttestationForbidden)
        );

        // 5. Payload tampering flips claim to Invalidated.
        let mut tampered_entries = ledger.entries.clone();
        tampered_entries[0].envelope.payload = serde_json::json!({"observed": false});
        assert_eq!(
            evaluate_claim(&claim(), &tampered_entries, &[valid_att], &trust, 120).state,
            ClaimState::Invalidated
        );
    }

    #[test]
    fn adversarial_ledger_anchor_detects_full_rewrite_and_truncation() {
        let mut ledger = EvidenceLedger::default();
        ledger
            .append(envelope("one", EvidenceType::DecisionProof, 100))
            .unwrap();
        ledger
            .append(envelope("two", EvidenceType::EnforcementReceipt, 101))
            .unwrap();
        ledger
            .append(envelope("three", EvidenceType::IndependentObservation, 102))
            .unwrap();

        let custody_p384 = VerifierSigner::ecdsa_p384(
            "custody-1",
            "external-custody",
            "custody-anchor-v1",
            VerifierKind::Independent,
            &[31u8; 48],
        )
        .unwrap();
        let custody_mldsa = VerifierSigner::ml_dsa_65(
            "custody-1",
            "external-custody",
            "custody-anchor-v1",
            VerifierKind::Independent,
            &[31u8; 32],
        )
        .unwrap();
        let custody_trust = VerifierTrustStore::default()
            .with_key(custody_p384.trusted_key())
            .with_key(custody_mldsa.trusted_key());

        let checkpoint =
            issue_hybrid_checkpoint(&[&custody_p384, &custody_mldsa], &ledger, 150).unwrap();
        assert!(
            ledger
                .verify_against_anchor(&checkpoint, &custody_trust)
                .is_ok()
        );

        // Stripping ML-DSA-65 signature from checkpoint fails closed.
        let mut downgraded_cp = checkpoint.clone();
        downgraded_cp.signatures.retain(|s| s.alg != ALG_ML_DSA_65);
        assert_eq!(
            ledger.verify_against_anchor(&downgraded_cp, &custody_trust),
            Err(EvidenceError::InvalidSignature)
        );

        // Appending a 4th entry remains anchored to the checkpoint at sequence 3.
        ledger
            .append(envelope("four", EvidenceType::IndependentObservation, 103))
            .unwrap();
        assert!(
            ledger
                .verify_against_anchor(&checkpoint, &custody_trust)
                .is_ok()
        );

        // Rewrite the entire ledger from sequence 1 onward, recomputing every SHA-256 hash cleanly.
        let mut rewritten = EvidenceLedger::default();
        rewritten
            .append(envelope("one-forged", EvidenceType::DecisionProof, 100))
            .unwrap();
        rewritten
            .append(envelope("two", EvidenceType::EnforcementReceipt, 101))
            .unwrap();
        rewritten
            .append(envelope("three", EvidenceType::IndependentObservation, 102))
            .unwrap();
        rewritten
            .append(envelope("four", EvidenceType::IndependentObservation, 103))
            .unwrap();
        assert!(rewritten.verify().valid);
        assert_eq!(
            rewritten.verify_against_anchor(&checkpoint, &custody_trust),
            Err(EvidenceError::AnchorDivergence)
        );

        // Truncating history below the anchored entry_count fails.
        let mut truncated = EvidenceLedger::default();
        truncated
            .append(envelope("one", EvidenceType::DecisionProof, 100))
            .unwrap();
        assert_eq!(
            truncated.verify_against_anchor(&checkpoint, &custody_trust),
            Err(EvidenceError::AnchorTruncated)
        );

        // Tampering checkpoint signature fails.
        let mut bad_checkpoint = checkpoint.clone();
        bad_checkpoint.signatures[0].signature = "00".repeat(96);
        assert_eq!(
            ledger.verify_against_anchor(&bad_checkpoint, &custody_trust),
            Err(EvidenceError::InvalidSignature)
        );
    }

    #[test]
    fn proof_bundle_verifies_artifact_and_detects_corruption() {
        let root = std::env::current_dir()
            .unwrap()
            .join("target")
            .join("e11-artifact-test");
        if root.exists() {
            fs::remove_dir_all(&root).unwrap();
        }
        fs::create_dir_all(&root).unwrap();
        let artifact_path = root.join("observation.json");
        let artifact_bytes = br#"{"observed":true}"#;
        fs::write(&artifact_path, artifact_bytes).unwrap();
        let artifact = ArtifactRef {
            sha256: sha256_digest(artifact_bytes),
            media_type: "application/json".into(),
            storage_path: artifact_path.to_string_lossy().into_owned(),
            byte_length: artifact_bytes.len() as u64,
        };
        let mut ledger = EvidenceLedger::default();
        let evidence = EvidenceEnvelope::issue(
            "artifact-observation",
            EvidenceType::IndependentObservation,
            "critical-control",
            vec!["claim".into()],
            "collector",
            ProducerRole::IndependentCollector,
            100,
            100,
            None,
            vec!["incident-1".into()],
            serde_json::json!({"observed":true}),
            Some(artifact),
            0,
            None,
        )
        .unwrap();
        let entry = ledger.append(evidence).unwrap().clone();
        let trust = independent_trust();
        let attestation = issue_independent_att("artifact-att", &entry.envelope, 101, 200);
        let bundle = ProofBundle {
            schema_version: "aipc.proof-bundle.v2".into(),
            bundle_id: "bundle".into(),
            claim: claim(),
            entries: ledger.entries.clone(),
            attestations: vec![attestation],
            ledger_head_sha256: ledger.verify().head_sha256.unwrap(),
        };
        assert!(verify_proof_bundle(&bundle, &trust, 120, &root).valid);
        fs::write(&artifact_path, b"corrupted").unwrap();
        let corrupted = verify_proof_bundle(&bundle, &trust, 120, &root);
        assert!(!corrupted.valid);
        assert_eq!(corrupted.artifact_failures, vec!["artifact-observation"]);
        fs::remove_dir_all(&root).unwrap();
    }
}
