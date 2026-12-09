//! Asymmetric verifier attestations and signed ledger checkpoints
//! (hybrid ECDSA P-384 + NIST FIPS 204 ML-DSA-65).
//!
//! Private signing keys stay outside `aipc-node` (for example in `aipc-verifier` or custody
//! tooling). The Node and verification components receive only public keys in a
//! [`VerifierTrustStore`]. Multi-signature verification uses AND logic across
//! `trust.effective_required_algs()` (`["ecdsa-p384-sha384", "ml-dsa-65"]` by default) so
//! stripping a signature or downgrading to HMAC fails closed.

use core::{
    hint::black_box,
    ptr::write_volatile,
    sync::atomic::{Ordering, compiler_fence},
};

use ml_dsa::{
    EncodedVerifyingKey, Keypair, MlDsa65, Seed as MlDsaSeed, Signature as MlDsaSignature,
    SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use p384::ecdsa::signature::{Signer, Verifier};
use p384::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::{
    AttestationEnvelope, EvidenceEnvelope, EvidenceError, EvidenceLedger, VerifierKind,
    validate_payload,
};

pub const ALG_ECDSA_P384_SHA384: &str = "ecdsa-p384-sha384";
pub const ALG_ML_DSA_65: &str = "ml-dsa-65";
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
            let raw = hex_decode(&key.public_key).ok_or_else(|| {
                EvidenceError::Crypto(format!("invalid hex publicKey for key {}", key.key_id))
            })?;
            match key.alg.as_str() {
                ALG_ECDSA_P384_SHA384 => {
                    VerifyingKey::from_sec1_bytes(&raw).map_err(|_| {
                        EvidenceError::Crypto(format!(
                            "invalid P-384 SEC1 publicKey for key {}",
                            key.key_id
                        ))
                    })?;
                }
                ALG_ML_DSA_65 => {
                    EncodedVerifyingKey::<MlDsa65>::try_from(raw.as_slice()).map_err(|_| {
                        EvidenceError::Crypto(format!(
                            "invalid ML-DSA-65 publicKey length for key {}",
                            key.key_id
                        ))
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

enum VerifierSigningKey {
    EcdsaP384(SigningKey),
    MlDsa65(Box<MlDsaSigningKey<MlDsa65>>),
}

/// Asymmetric signer for independent verifiers and external ledger checkpoint custody.
/// Holds private key material; never load inside `aipc-node`.
pub struct VerifierSigner {
    key_id: String,
    verifier_id: String,
    verifier_type: String,
    kind: VerifierKind,
    key: VerifierSigningKey,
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

impl VerifierSigner {
    /// `secret_scalar` is the 48-byte big-endian P-384 private scalar.
    pub fn ecdsa_p384(
        key_id: impl Into<String>,
        verifier_id: impl Into<String>,
        verifier_type: impl Into<String>,
        kind: VerifierKind,
        secret_scalar: &[u8],
    ) -> Result<Self, EvidenceError> {
        let key = SigningKey::from_slice(secret_scalar).map_err(|_| {
            EvidenceError::Crypto(
                "verifier signing key must be a valid 48-byte P-384 scalar".into(),
            )
        })?;
        Ok(Self {
            key_id: key_id.into(),
            verifier_id: verifier_id.into(),
            verifier_type: verifier_type.into(),
            kind,
            key: VerifierSigningKey::EcdsaP384(key),
        })
    }

    /// Generates a fresh P-384 key from the operating system CSPRNG.
    pub fn generate_ecdsa_p384(
        key_id: impl Into<String>,
        verifier_id: impl Into<String>,
        verifier_type: impl Into<String>,
        kind: VerifierKind,
    ) -> Self {
        loop {
            let mut scalar = [0u8; 48];
            getrandom::fill(&mut scalar).expect("operating system CSPRNG unavailable");
            let candidate = SigningKey::from_slice(&scalar);
            zeroize_slice(&mut scalar);
            if let Ok(key) = candidate {
                return Self {
                    key_id: key_id.into(),
                    verifier_id: verifier_id.into(),
                    verifier_type: verifier_type.into(),
                    kind,
                    key: VerifierSigningKey::EcdsaP384(key),
                };
            }
        }
    }

    /// Loads a P-384 signer from a hex-encoded 48-byte scalar, zeroizing temporary decoded bytes.
    pub fn ecdsa_p384_from_hex(
        key_id: impl Into<String>,
        verifier_id: impl Into<String>,
        verifier_type: impl Into<String>,
        kind: VerifierKind,
        secret_scalar_hex: &str,
    ) -> Result<Self, EvidenceError> {
        let mut bytes = hex_decode(secret_scalar_hex.trim())
            .ok_or_else(|| EvidenceError::Crypto("verifier signing key must be valid hex".into()))?;
        let result = Self::ecdsa_p384(key_id, verifier_id, verifier_type, kind, &bytes);
        zeroize_slice(&mut bytes);
        result
    }

    /// `seed_32` is the 32-byte FIPS 204 ML-DSA-65 seed.
    pub fn ml_dsa_65(
        key_id: impl Into<String>,
        verifier_id: impl Into<String>,
        verifier_type: impl Into<String>,
        kind: VerifierKind,
        seed_32: &[u8],
    ) -> Result<Self, EvidenceError> {
        if seed_32.len() != 32 {
            return Err(EvidenceError::Crypto(
                "verifier ML-DSA-65 seed must be exactly 32 bytes".into(),
            ));
        }
        let mut seed_arr = [0u8; 32];
        seed_arr.copy_from_slice(seed_32);
        let seed = MlDsaSeed::from(seed_arr);
        let key = Box::new(MlDsaSigningKey::<MlDsa65>::from_seed(&seed));
        zeroize_slice(&mut seed_arr);
        Ok(Self {
            key_id: key_id.into(),
            verifier_id: verifier_id.into(),
            verifier_type: verifier_type.into(),
            kind,
            key: VerifierSigningKey::MlDsa65(key),
        })
    }

    /// Generates a fresh FIPS 204 ML-DSA-65 key from the operating system CSPRNG.
    pub fn generate_ml_dsa_65(
        key_id: impl Into<String>,
        verifier_id: impl Into<String>,
        verifier_type: impl Into<String>,
        kind: VerifierKind,
    ) -> Self {
        let mut seed_arr = [0u8; 32];
        getrandom::fill(&mut seed_arr).expect("operating system CSPRNG unavailable");
        let seed = MlDsaSeed::from(seed_arr);
        let key = Box::new(MlDsaSigningKey::<MlDsa65>::from_seed(&seed));
        zeroize_slice(&mut seed_arr);
        Self {
            key_id: key_id.into(),
            verifier_id: verifier_id.into(),
            verifier_type: verifier_type.into(),
            kind,
            key: VerifierSigningKey::MlDsa65(key),
        }
    }

    /// Loads an ML-DSA-65 signer from a hex-encoded 32-byte seed, zeroizing temporary bytes.
    pub fn ml_dsa_65_from_hex(
        key_id: impl Into<String>,
        verifier_id: impl Into<String>,
        verifier_type: impl Into<String>,
        kind: VerifierKind,
        seed_hex: &str,
    ) -> Result<Self, EvidenceError> {
        let mut bytes = hex_decode(seed_hex.trim())
            .ok_or_else(|| EvidenceError::Crypto("verifier ML-DSA-65 seed must be valid hex".into()))?;
        let result = Self::ml_dsa_65(key_id, verifier_id, verifier_type, kind, &bytes);
        zeroize_slice(&mut bytes);
        result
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
        match &self.key {
            VerifierSigningKey::EcdsaP384(key) => {
                let mut raw = key.to_bytes();
                let hex = hex_encode(&raw);
                zeroize_slice(raw.as_mut_slice());
                hex
            }
            VerifierSigningKey::MlDsa65(key) => hex_encode(key.as_seed().as_slice()),
        }
    }

    pub fn alg(&self) -> &'static str {
        match &self.key {
            VerifierSigningKey::EcdsaP384(_) => ALG_ECDSA_P384_SHA384,
            VerifierSigningKey::MlDsa65(_) => ALG_ML_DSA_65,
        }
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
        let public_key = match &self.key {
            VerifierSigningKey::EcdsaP384(key) => {
                hex_encode(VerifyingKey::from(key).to_sec1_point(true).as_bytes())
            }
            VerifierSigningKey::MlDsa65(key) => hex_encode(&key.verifying_key().encode()),
        };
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
        let message = attestation_signing_message(attestation, self.alg(), &self.key_id);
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
        let message = checkpoint_signing_message(checkpoint, self.alg(), &self.key_id);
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
        let signature_hex = match &self.key {
            VerifierSigningKey::EcdsaP384(key) => {
                let signature: Signature = key.sign(message);
                hex_encode(&signature.to_bytes())
            }
            VerifierSigningKey::MlDsa65(key) => {
                let sig = key
                    .expanded_key()
                    .sign_deterministic(message, &[])
                    .map_err(|_| EvidenceError::Crypto("ML-DSA-65 signing failed".into()))?;
                hex_encode(&sig.encode())
            }
        };
        Ok(AttestationSignature {
            alg: self.alg().into(),
            key_id: self.key_id.clone(),
            signature: signature_hex,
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
    let mut envelope = first.issue_attestation(
        attestation_id,
        evidence,
        issued_at_epoch,
        expires_at_epoch,
    )?;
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
) -> Vec<u8> {
    format!(
        "{ATTESTATION_SIGNATURE_DOMAIN}\nattestationId={}\nevidenceId={}\nevidencePayloadSha256={}\nverifierId={}\nverifierType={}\nissuedAtEpoch={}\nexpiresAtEpoch={}\nalg={alg}\nkeyId={key_id}\n",
        attestation.attestation_id,
        attestation.evidence_id,
        attestation.evidence_payload_sha256,
        attestation.verifier_id,
        attestation.verifier_type,
        attestation.issued_at_epoch,
        attestation.expires_at_epoch,
    )
    .into_bytes()
}

/// Canonical domain-separated bytes signed for `LedgerCheckpoint`.
pub fn checkpoint_signing_message(
    checkpoint: &LedgerCheckpoint,
    alg: &str,
    key_id: &str,
) -> Vec<u8> {
    format!(
        "{LEDGER_CHECKPOINT_SIGNATURE_DOMAIN}\nschemaVersion={}\nsequence={}\nentryCount={}\nheadSha256={}\nissuedAtEpoch={}\nsignerId={}\nalg={alg}\nkeyId={key_id}\n",
        checkpoint.schema_version,
        checkpoint.sequence,
        checkpoint.entry_count,
        checkpoint.head_sha256,
        checkpoint.issued_at_epoch,
        checkpoint.signer_id,
    )
    .into_bytes()
}

pub(crate) fn verify_signatures_for_signer(
    signer_id: &str,
    expected_verifier_type: Option<&str>,
    signatures: &[AttestationSignature],
    trust: &VerifierTrustStore,
    build_message: impl Fn(&str, &str) -> Vec<u8>,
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
                let message = build_message(&sig.alg, &sig.key_id);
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
                    .find(|key| verify_message(&message, sig, key))
                    .cloned()
            });
        let Some(verified_key) = message_and_key else {
            return Err(EvidenceError::InvalidSignature);
        };
        if let Some(prev) = &matched_key {
            if prev.kind != verified_key.kind
                || prev.verifier_type != verified_key.verifier_type
            {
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

fn verify_message(
    message: &[u8],
    signature: &AttestationSignature,
    key: &TrustedVerifierKey,
) -> bool {
    match key.alg.as_str() {
        ALG_ECDSA_P384_SHA384 => {
            let Some(public) = hex_decode(&key.public_key) else {
                return false;
            };
            let Ok(verifying) = VerifyingKey::from_sec1_bytes(&public) else {
                return false;
            };
            let Some(raw) = hex_decode(&signature.signature) else {
                return false;
            };
            let Ok(parsed) = Signature::from_slice(&raw) else {
                return false;
            };
            verifying.verify(message, &parsed).is_ok()
        }
        ALG_ML_DSA_65 => {
            let Some(public) = hex_decode(&key.public_key) else {
                return false;
            };
            let Ok(enc_vk) = EncodedVerifyingKey::<MlDsa65>::try_from(public.as_slice()) else {
                return false;
            };
            let vk = Box::new(MlDsaVerifyingKey::<MlDsa65>::decode(&enc_vk));
            let Some(raw) = hex_decode(&signature.signature) else {
                return false;
            };
            let Ok(sig) = MlDsaSignature::<MlDsa65>::try_from(raw.as_slice()).map(Box::new) else {
                return false;
            };
            vk.verify_with_context(message, &[], &sig)
        }
        _ => false,
    }
}

fn zeroize_slice(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: `byte` points to valid initialized mutable memory inside `bytes`.
        unsafe {
            write_volatile(byte as *mut u8, 0);
        }
    }
    black_box(bytes);
    compiler_fence(Ordering::SeqCst);
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(value: &str) -> Option<Vec<u8>> {
    if value.len() % 2 != 0 {
        return None;
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| Some((nibble(pair[0])? << 4) | nibble(pair[1])?))
        .collect()
}

fn nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}
