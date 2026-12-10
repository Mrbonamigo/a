//! Asymmetric verifier attestations and signed ledger checkpoints
//! (hybrid ECDSA P-384 + NIST FIPS 204 ML-DSA-65).
//!
//! Private signing keys stay outside `aipc-node` (for example in `aipc-verifier` or custody
//! tooling). The Node and verification components receive only public keys in a
//! [`VerifierTrustStore`]. Multi-signature verification uses AND logic across
//! `trust.effective_required_algs()` (`["ecdsa-p384-sha384", "ml-dsa-65"]` by default) so
//! stripping a signature or downgrading to HMAC fails closed.

use aipc_crypto::hybrid::{self, HybridSigningKey, signing_message};
use serde::{Deserialize, Serialize};

use crate::{
    AttestationEnvelope, EvidenceEnvelope, EvidenceError, EvidenceLedger, VerifierKind,
    validate_payload,
};

pub use aipc_crypto::hybrid::{ALG_ECDSA_P384_SHA384, ALG_ML_DSA_65};
pub const ATTESTATION_SIGNATURE_DOMAIN: &str = "aipc.evidence-attestation.v2";
pub const LEDGER_CHECKPOINT_SCHEMA_VERSION: &str = "aipc.ledger-checkpoint.v2";
pub const LEDGER_CHECKPOINT_SIGNATURE_DOMAIN: &str = "aipc.ledger-checkpoint.v2";

/// One asymmetric signature attached to an attestation or ledger checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestationSignature {
    pub alg: String,
    pub key_id: String,
    /// Lowercase hex. ECDSA P-384: 96 bytes (`r || s`); ML-DSA-65: 3309 bytes.
    pub signature: String,
}

/// Public verifier key trusted by the Node or an offline verifier. Contains public material only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustedVerifierKey {
    pub key_id: String,
    pub verifier_id: String,
    pub verifier_type: String,
    pub kind: VerifierKind,
    pub alg: String,
    /// Lowercase hex. ECDSA P-384: 49-byte SEC1 compressed point; ML-DSA-65: 1952-byte FIPS 204 key.
    pub public_key: String,
}

/// Public-only trust store configuring trusted verifier or checkpoint custody keys.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifierTrustStore {
    #[serde(default)]
    pub keys: Vec<TrustedVerifierKey>,
    /// Algorithms that must all be present and valid (AND logic).
    /// Empty defaults to `["ecdsa-p384-sha384", "ml-dsa-65"]`.
    #[serde(default)]
    pub required_algs: Vec<String>,
}

impl VerifierTrustStore {
    pub fn with_key(mut self, key: TrustedVerifierKey) -> Self {
        self.keys.push(key);
        self
    }

    pub fn with_keys(mut self, keys: impl IntoIterator<Item = TrustedVerifierKey>) -> Self {
        self.keys.extend(keys);
        self
    }

    pub fn with_required_algs(mut self, algs: Vec<String>) -> Self {
        self.required_algs = algs;
        self
    }

    pub fn effective_required_algs(&self) -> Vec<&str> {
        if self.required_algs.is_empty() {
            vec![ALG_ECDSA_P384_SHA384, ALG_ML_DSA_65]
        } else {
            self.required_algs.iter().map(String::as_str).collect()
        }
    }

    /// Ensures the trust store is non-empty, forbids symmetric `hmac*` algorithms, and verifies
    /// that every key decodes cleanly as a supported asymmetric public key.
    pub fn validate_public_only(&self) -> Result<(), EvidenceError> {
        if self.keys.is_empty() {
            return Err(EvidenceError::Crypto(
                "verifier trust store declares no trusted public keys".into(),
            ));
        }
        for alg in &self.required_algs {
            if is_hmac_alg(alg) {
                return Err(EvidenceError::SymmetricSchemeForbidden);
            }
            if alg != ALG_ECDSA_P384_SHA384 && alg != ALG_ML_DSA_65 {
                return Err(EvidenceError::Crypto(format!(
                    "unsupported required signature algorithm: {alg}"
                )));
            }
        }
        for key in &self.keys {
            if is_hmac_alg(&key.alg) {
                return Err(EvidenceError::SymmetricSchemeForbidden);
            }
            match key.alg.as_str() {
                ALG_ECDSA_P384_SHA384 | ALG_ML_DSA_65 => {
                    hybrid::validate_public_key(&key.alg, &key.public_key).map_err(|error| {
                        EvidenceError::Crypto(format!("{error} for key {}", key.key_id))
                    })?;
                }
                other => {
                    return Err(EvidenceError::Crypto(format!(
                        "unsupported verifier key algorithm: {other}"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Asymmetric signer for independent verifiers and external ledger checkpoint custody.
/// Holds private key material; never load inside `aipc-node`.
pub struct VerifierSigner {
    key_id: String,
    verifier_id: String,
    verifier_type: String,
    kind: VerifierKind,
    key: HybridSigningKey,
}

impl std::fmt::Debug for VerifierSigner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VerifierSigner")
            .field("key_id", &self.key_id)
            .field("verifier_id", &self.verifier_id)
            .field("verifier_type", &self.verifier_type)
            .field("kind", &self.kind)
            .field("alg", &self.alg())
            .field("key", &"<redacted>")
            .finish()
    }
}

fn crypto(error: hybrid::HybridError) -> EvidenceError {
    EvidenceError::Crypto(format!("verifier {error}"))
}

impl VerifierSigner {
    fn with(
        key_id: impl Into<String>,
        verifier_id: impl Into<String>,
        verifier_type: impl Into<String>,
        kind: VerifierKind,
        key: HybridSigningKey,
    ) -> Self {
        Self {
            key_id: key_id.into(),
            verifier_id: verifier_id.into(),
            verifier_type: verifier_type.into(),
            kind,
            key,
        }
    }

    /// `secret_scalar` is the 48-byte big-endian P-384 private scalar.
    pub fn ecdsa_p384(
        key_id: impl Into<String>,
        verifier_id: impl Into<String>,
        verifier_type: impl Into<String>,
        kind: VerifierKind,
        secret_scalar: &[u8],
    ) -> Result<Self, EvidenceError> {
        let key = HybridSigningKey::ecdsa_p384(secret_scalar).map_err(crypto)?;
        Ok(Self::with(key_id, verifier_id, verifier_type, kind, key))
    }

    /// Generates a fresh P-384 key from the operating system CSPRNG.
    pub fn generate_ecdsa_p384(
        key_id: impl Into<String>,
        verifier_id: impl Into<String>,
        verifier_type: impl Into<String>,
        kind: VerifierKind,
    ) -> Self {
        let key = HybridSigningKey::generate(ALG_ECDSA_P384_SHA384).expect("supported algorithm");
        Self::with(key_id, verifier_id, verifier_type, kind, key)
    }

    /// Loads a P-384 signer from a hex-encoded 48-byte scalar.
    pub fn ecdsa_p384_from_hex(
        key_id: impl Into<String>,
        verifier_id: impl Into<String>,
        verifier_type: impl Into<String>,
        kind: VerifierKind,
        secret_scalar_hex: &str,
    ) -> Result<Self, EvidenceError> {
        let key = HybridSigningKey::from_secret_hex(ALG_ECDSA_P384_SHA384, secret_scalar_hex)
            .map_err(crypto)?;
        Ok(Self::with(key_id, verifier_id, verifier_type, kind, key))
    }

    /// `seed_32` is the 32-byte FIPS 204 ML-DSA-65 seed.
    pub fn ml_dsa_65(
        key_id: impl Into<String>,
        verifier_id: impl Into<String>,
        verifier_type: impl Into<String>,
        kind: VerifierKind,
        seed_32: &[u8],
    ) -> Result<Self, EvidenceError> {
        let key = HybridSigningKey::ml_dsa_65(seed_32).map_err(crypto)?;
        Ok(Self::with(key_id, verifier_id, verifier_type, kind, key))
    }

    /// Generates a fresh FIPS 204 ML-DSA-65 key from the operating system CSPRNG.
    pub fn generate_ml_dsa_65(
        key_id: impl Into<String>,
        verifier_id: impl Into<String>,
        verifier_type: impl Into<String>,
        kind: VerifierKind,
    ) -> Self {
        let key = HybridSigningKey::generate(ALG_ML_DSA_65).expect("supported algorithm");
        Self::with(key_id, verifier_id, verifier_type, kind, key)
    }

    /// Loads an ML-DSA-65 signer from a hex-encoded 32-byte seed.
    pub fn ml_dsa_65_from_hex(
        key_id: impl Into<String>,
        verifier_id: impl Into<String>,
        verifier_type: impl Into<String>,
        kind: VerifierKind,
        seed_hex: &str,
    ) -> Result<Self, EvidenceError> {
        let key = HybridSigningKey::from_secret_hex(ALG_ML_DSA_65, seed_hex).map_err(crypto)?;
        Ok(Self::with(key_id, verifier_id, verifier_type, kind, key))
    }

    /// Generates a matched hybrid `(ECDSA P-384, ML-DSA-65)` signer pair.
    pub fn generate_hybrid_pair(
        key_id: &str,
        verifier_id: &str,
        verifier_type: &str,
        kind: VerifierKind,
    ) -> (Self, Self) {
        (
            Self::generate_ecdsa_p384(key_id, verifier_id, verifier_type, kind),
            Self::generate_ml_dsa_65(key_id, verifier_id, verifier_type, kind),
        )
    }

    /// Hex of the private material (48-byte P-384 scalar or 32-byte ML-DSA-65 seed).
    /// Never embed in Node.
    pub fn export_secret_hex(&self) -> String {
        self.key.export_secret_hex()
    }

    pub fn alg(&self) -> &'static str {
        self.key.alg()
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn verifier_id(&self) -> &str {
        &self.verifier_id
    }

    pub fn verifier_type(&self) -> &str {
        &self.verifier_type
    }

    pub fn kind(&self) -> VerifierKind {
        self.kind
    }

    /// Public half suitable for `VerifierTrustStore`.
    pub fn trusted_key(&self) -> TrustedVerifierKey {
        let public_key = self.key.public_key_hex();
        TrustedVerifierKey {
            key_id: self.key_id.clone(),
            verifier_id: self.verifier_id.clone(),
            verifier_type: self.verifier_type.clone(),
            kind: self.kind,
            alg: self.alg().into(),
            public_key,
        }
    }

    pub fn sign_attestation(
        &self,
        attestation: &AttestationEnvelope,
    ) -> Result<AttestationSignature, EvidenceError> {
        if attestation.verifier_id != self.verifier_id
            || attestation.verifier_type != self.verifier_type
        {
            return Err(EvidenceError::IncompatibleVerifier);
        }
        let message = attestation_signing_message(attestation, self.alg(), &self.key_id)?;
        self.sign_message(&message)
    }

    pub fn add_attestation_signature(
        &self,
        attestation: &mut AttestationEnvelope,
    ) -> Result<(), EvidenceError> {
        let sig = self.sign_attestation(attestation)?;
        attestation
            .signatures
            .retain(|existing| !(existing.key_id == sig.key_id && existing.alg == sig.alg));
        attestation.signatures.push(sig);
        Ok(())
    }

    pub fn issue_attestation(
        &self,
        attestation_id: impl Into<String>,
        evidence: &EvidenceEnvelope,
        issued_at_epoch: i64,
        expires_at_epoch: i64,
    ) -> Result<AttestationEnvelope, EvidenceError> {
        if expires_at_epoch <= issued_at_epoch {
            return Err(EvidenceError::Stale);
        }
        validate_payload(evidence)?;
        if self.kind == VerifierKind::Independent && self.verifier_id == evidence.producer_id {
            return Err(EvidenceError::SelfAttestationForbidden);
        }
        let mut envelope = AttestationEnvelope {
            schema_version: "aipc.attestation.v2".into(),
            attestation_id: attestation_id.into(),
            evidence_id: evidence.evidence_id.clone(),
            evidence_payload_sha256: evidence.payload_sha256.clone(),
            verifier_id: self.verifier_id.clone(),
            verifier_type: self.verifier_type.clone(),
            issued_at_epoch,
            expires_at_epoch,
            signature_scheme: "hybrid-pqc-v2".into(),
            signature: String::new(),
            signatures: Vec::new(),
        };
        let sig = self.sign_attestation(&envelope)?;
        envelope.signatures.push(sig);
        Ok(envelope)
    }

    pub fn sign_checkpoint(
        &self,
        checkpoint: &LedgerCheckpoint,
    ) -> Result<AttestationSignature, EvidenceError> {
        if checkpoint.signer_id != self.verifier_id {
            return Err(EvidenceError::IncompatibleVerifier);
        }
        let message = checkpoint_signing_message(checkpoint, self.alg(), &self.key_id)?;
        self.sign_message(&message)
    }

    pub fn add_checkpoint_signature(
        &self,
        checkpoint: &mut LedgerCheckpoint,
    ) -> Result<(), EvidenceError> {
        let sig = self.sign_checkpoint(checkpoint)?;
        checkpoint
            .signatures
            .retain(|existing| !(existing.key_id == sig.key_id && existing.alg == sig.alg));
        checkpoint.signatures.push(sig);
        Ok(())
    }

    pub fn issue_checkpoint(
        &self,
        ledger: &EvidenceLedger,
        issued_at_epoch: i64,
    ) -> Result<LedgerCheckpoint, EvidenceError> {
        let verification = ledger.verify();
        if !verification.valid {
            return Err(EvidenceError::AnchorInvalid(verification.issues.join(",")));
        }
        let last = ledger
            .entries
            .last()
            .ok_or_else(|| EvidenceError::AnchorInvalid("ledger is empty".into()))?;
        let mut checkpoint = LedgerCheckpoint {
            schema_version: LEDGER_CHECKPOINT_SCHEMA_VERSION.into(),
            sequence: last.envelope.sequence,
            entry_count: ledger.entries.len(),
            head_sha256: last.entry_sha256.clone(),
            issued_at_epoch,
            signer_id: self.verifier_id.clone(),
            signatures: Vec::new(),
        };
        let sig = self.sign_checkpoint(&checkpoint)?;
        checkpoint.signatures.push(sig);
        Ok(checkpoint)
    }

    fn sign_message(&self, message: &[u8]) -> Result<AttestationSignature, EvidenceError> {
        Ok(AttestationSignature {
            alg: self.alg().into(),
            key_id: self.key_id.clone(),
            signature: self.key.sign(message).map_err(crypto)?,
        })
    }
}

/// Issues a multi-signed `AttestationEnvelope` (for example `ecdsa-p384-sha384` + `ml-dsa-65`).
pub fn issue_hybrid_attestation(
    signers: &[&VerifierSigner],
    attestation_id: impl Into<String>,
    evidence: &EvidenceEnvelope,
    issued_at_epoch: i64,
    expires_at_epoch: i64,
) -> Result<AttestationEnvelope, EvidenceError> {
    let first = signers.first().ok_or(EvidenceError::InvalidSignature)?;
    let mut envelope =
        first.issue_attestation(attestation_id, evidence, issued_at_epoch, expires_at_epoch)?;
    for signer in &signers[1..] {
        signer.add_attestation_signature(&mut envelope)?;
    }
    Ok(envelope)
}

/// Issues a multi-signed `LedgerCheckpoint` (for example `ecdsa-p384-sha384` + `ml-dsa-65`).
pub fn issue_hybrid_checkpoint(
    signers: &[&VerifierSigner],
    ledger: &EvidenceLedger,
    issued_at_epoch: i64,
) -> Result<LedgerCheckpoint, EvidenceError> {
    let first = signers.first().ok_or(EvidenceError::InvalidSignature)?;
    let mut checkpoint = first.issue_checkpoint(ledger, issued_at_epoch)?;
    for signer in &signers[1..] {
        signer.add_checkpoint_signature(&mut checkpoint)?;
    }
    Ok(checkpoint)
}

/// Externally custodied signed checkpoint anchoring an append-only `EvidenceLedger`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LedgerCheckpoint {
    pub schema_version: String,
    pub sequence: u64,
    pub entry_count: usize,
    pub head_sha256: String,
    pub issued_at_epoch: i64,
    pub signer_id: String,
    #[serde(default)]
    pub signatures: Vec<AttestationSignature>,
}

impl LedgerCheckpoint {
    pub fn verify(&self, trust: &VerifierTrustStore) -> Result<TrustedVerifierKey, EvidenceError> {
        if self.schema_version != LEDGER_CHECKPOINT_SCHEMA_VERSION {
            return Err(EvidenceError::AnchorInvalid(
                "unsupported ledger checkpoint schemaVersion".into(),
            ));
        }
        if self.sequence == 0 || self.entry_count < self.sequence as usize {
            return Err(EvidenceError::AnchorInvalid(
                "invalid checkpoint sequence or entryCount".into(),
            ));
        }
        verify_signatures_for_signer(
            &self.signer_id,
            None,
            &self.signatures,
            trust,
            |alg, key_id| checkpoint_signing_message(self, alg, key_id),
        )
    }
}

/// Canonical domain-separated bytes signed for `AttestationEnvelope`.
pub fn attestation_signing_message(
    attestation: &AttestationEnvelope,
    alg: &str,
    key_id: &str,
) -> Result<Vec<u8>, EvidenceError> {
    signing_message(
        ATTESTATION_SIGNATURE_DOMAIN,
        &[
            ("attestationId", &attestation.attestation_id),
            ("evidenceId", &attestation.evidence_id),
            (
                "evidencePayloadSha256",
                &attestation.evidence_payload_sha256,
            ),
            ("verifierId", &attestation.verifier_id),
            ("verifierType", &attestation.verifier_type),
            ("issuedAtEpoch", &attestation.issued_at_epoch.to_string()),
            ("expiresAtEpoch", &attestation.expires_at_epoch.to_string()),
            ("alg", alg),
            ("keyId", key_id),
        ],
    )
    .map_err(|error| EvidenceError::Crypto(error.0))
}

/// Canonical domain-separated bytes signed for `LedgerCheckpoint`.
pub fn checkpoint_signing_message(
    checkpoint: &LedgerCheckpoint,
    alg: &str,
    key_id: &str,
) -> Result<Vec<u8>, EvidenceError> {
    signing_message(
        LEDGER_CHECKPOINT_SIGNATURE_DOMAIN,
        &[
            ("schemaVersion", &checkpoint.schema_version),
            ("sequence", &checkpoint.sequence.to_string()),
            ("entryCount", &checkpoint.entry_count.to_string()),
            ("headSha256", &checkpoint.head_sha256),
            ("issuedAtEpoch", &checkpoint.issued_at_epoch.to_string()),
            ("signerId", &checkpoint.signer_id),
            ("alg", alg),
            ("keyId", key_id),
        ],
    )
    .map_err(|error| EvidenceError::Crypto(error.0))
}

pub(crate) fn verify_signatures_for_signer(
    signer_id: &str,
    expected_verifier_type: Option<&str>,
    signatures: &[AttestationSignature],
    trust: &VerifierTrustStore,
    build_message: impl Fn(&str, &str) -> Result<Vec<u8>, EvidenceError>,
) -> Result<TrustedVerifierKey, EvidenceError> {
    if trust.keys.is_empty() || signatures.is_empty() {
        return Err(EvidenceError::InvalidSignature);
    }
    let mut matched_key: Option<TrustedVerifierKey> = None;
    for alg in trust.effective_required_algs() {
        if is_hmac_alg(alg) {
            return Err(EvidenceError::SymmetricSchemeForbidden);
        }
        let message_and_key = signatures
            .iter()
            .filter(|sig| sig.alg == alg)
            .find_map(|sig| {
                // A field that cannot be framed (a line break) verifies nothing.
                let message = build_message(&sig.alg, &sig.key_id).ok()?;
                trust
                    .keys
                    .iter()
                    .filter(|key| {
                        key.key_id == sig.key_id
                            && key.alg == alg
                            && key.verifier_id == signer_id
                            && expected_verifier_type
                                .is_none_or(|expected| key.verifier_type == expected)
                    })
                    .find(|key| hybrid::verify(alg, &key.public_key, &message, &sig.signature))
                    .cloned()
            });
        let Some(verified_key) = message_and_key else {
            return Err(EvidenceError::InvalidSignature);
        };
        if let Some(prev) = &matched_key {
            if prev.kind != verified_key.kind || prev.verifier_type != verified_key.verifier_type {
                return Err(EvidenceError::IncompatibleVerifier);
            }
        } else {
            matched_key = Some(verified_key);
        }
    }
    matched_key.ok_or(EvidenceError::InvalidSignature)
}

pub(crate) fn is_hmac_alg(scheme: &str) -> bool {
    scheme.trim().to_ascii_lowercase().starts_with("hmac")
}
