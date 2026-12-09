//! Asymmetric Charter, DelegationGrant, and RevocationRecord signatures
//! (hybrid ECDSA P-384 + NIST FIPS 204 ML-DSA-65).
//!
//! `content_sha256` and the `sha256-attestation-v1` attestation prove integrity only: anyone who can
//! edit a Charter can recompute them. Authenticity comes from the signatures in this module. An
//! authority signs with private keys that never leave the issuing side; verifiers (nodes, the
//! decision engine) hold only public keys in an [`AuthorityTrustStore`] declared by the Constitution,
//! so a verifier cannot mint authority.
//!
//! Every signature binds the protocol version, the issuer, the payload hash, the algorithm, and the
//! key id under a fixed domain-separation label, so a signature cannot be replayed across issuers,
//! algorithms, or keys. Verification is an AND over the trust store's required algorithms
//! (`["ecdsa-p384-sha384", "ml-dsa-65"]` by default): stripping one signature fails closed.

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

use crate::{AuthorityError, CharterEnvelope, DelegationGrant, RevocationRecord};

pub const CHARTER_SIGNATURE_DOMAIN: &str = "aipc.charter-signature.v1";
pub const DELEGATION_GRANT_SIGNATURE_DOMAIN: &str = "aipc.delegation-grant-signature.v1";
pub const REVOCATION_SIGNATURE_DOMAIN: &str = "aipc.revocation-signature.v1";
pub const ALG_ECDSA_P384_SHA384: &str = "ecdsa-p384-sha384";
pub const ALG_ML_DSA_65: &str = "ml-dsa-65";

/// One asymmetric signature over a Charter, DelegationGrant, or RevocationRecord.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CharterSignature {
    pub alg: String,
    pub key_id: String,
    /// Lowercase hex. ECDSA P-384: 96 bytes (`r || s`); ML-DSA-65: 3309 bytes.
    pub signature: String,
}

/// A public key the Constitution trusts to issue Charters, grants, or revocations for one issuer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustedAuthorityKey {
    pub key_id: String,
    pub issuer_id: String,
    pub alg: String,
    /// Lowercase hex. ECDSA P-384: 49-byte SEC1 compressed point; ML-DSA-65: 1952-byte FIPS 204 key.
    pub public_key: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorityTrustStore {
    #[serde(default)]
    pub keys: Vec<TrustedAuthorityKey>,
    /// Algorithms that must all be present and valid (AND logic).
    /// Empty defaults to `["ecdsa-p384-sha384", "ml-dsa-65"]`.
    #[serde(default)]
    pub required_algs: Vec<String>,
}

impl AuthorityTrustStore {
    pub fn with_key(mut self, key: TrustedAuthorityKey) -> Self {
        self.keys.push(key);
        self
    }

    pub fn with_keys(mut self, keys: impl IntoIterator<Item = TrustedAuthorityKey>) -> Self {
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
}

enum AuthoritySigningKey {
    EcdsaP384(SigningKey),
    MlDsa65(Box<MlDsaSigningKey<MlDsa65>>),
}

/// Issuing side. Holds private key material; keep it out of verifiers and out of the repository.
pub struct AuthoritySigner {
    key_id: String,
    issuer_id: String,
    key: AuthoritySigningKey,
}

impl std::fmt::Debug for AuthoritySigner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AuthoritySigner")
            .field("key_id", &self.key_id)
            .field("issuer_id", &self.issuer_id)
            .field("alg", &self.alg())
            .field("key", &"<redacted>")
            .finish()
    }
}

impl AuthoritySigner {
    /// `secret_scalar` is the 48-byte big-endian P-384 private scalar.
    pub fn ecdsa_p384(
        key_id: impl Into<String>,
        issuer_id: impl Into<String>,
        secret_scalar: &[u8],
    ) -> Result<Self, AuthorityError> {
        let key = SigningKey::from_slice(secret_scalar).map_err(|_| {
            AuthorityError::Contract(
                "authority signing key must be a valid 48-byte P-384 scalar".into(),
            )
        })?;
        Ok(Self {
            key_id: key_id.into(),
            issuer_id: issuer_id.into(),
            key: AuthoritySigningKey::EcdsaP384(key),
        })
    }

    /// Generates a fresh ECDSA P-384 key from the operating system's CSPRNG.
    pub fn generate_ecdsa_p384(key_id: impl Into<String>, issuer_id: impl Into<String>) -> Self {
        loop {
            let mut scalar = [0u8; 48];
            getrandom::fill(&mut scalar).expect("operating system CSPRNG unavailable");
            let candidate = SigningKey::from_slice(&scalar);
            zeroize_slice(&mut scalar);
            if let Ok(key) = candidate {
                return Self {
                    key_id: key_id.into(),
                    issuer_id: issuer_id.into(),
                    key: AuthoritySigningKey::EcdsaP384(key),
                };
            }
        }
    }

    /// Hex-encoded 48-byte P-384 private scalar.
    pub fn ecdsa_p384_from_hex(
        key_id: impl Into<String>,
        issuer_id: impl Into<String>,
        secret_scalar_hex: &str,
    ) -> Result<Self, AuthorityError> {
        let mut bytes = hex_decode(secret_scalar_hex.trim())
            .ok_or_else(|| AuthorityError::Contract("authority signing key must be hex".into()))?;
        let res = Self::ecdsa_p384(key_id, issuer_id, &bytes);
        zeroize_slice(&mut bytes);
        res
    }

    /// `seed_32` is the 32-byte FIPS 204 ML-DSA-65 seed.
    pub fn ml_dsa_65(
        key_id: impl Into<String>,
        issuer_id: impl Into<String>,
        seed_32: &[u8],
    ) -> Result<Self, AuthorityError> {
        if seed_32.len() != 32 {
            return Err(AuthorityError::Contract(
                "ML-DSA-65 signing seed must be exactly 32 bytes".into(),
            ));
        }
        let mut seed_arr = [0u8; 32];
        seed_arr.copy_from_slice(seed_32);
        let seed = MlDsaSeed::from(seed_arr);
        let key = Box::new(MlDsaSigningKey::<MlDsa65>::from_seed(&seed));
        zeroize_slice(&mut seed_arr);
        Ok(Self {
            key_id: key_id.into(),
            issuer_id: issuer_id.into(),
            key: AuthoritySigningKey::MlDsa65(key),
        })
    }

    /// Generates a fresh FIPS 204 ML-DSA-65 keypair from a 32-byte OS CSPRNG seed.
    pub fn generate_ml_dsa_65(key_id: impl Into<String>, issuer_id: impl Into<String>) -> Self {
        let mut seed_arr = [0u8; 32];
        getrandom::fill(&mut seed_arr).expect("operating system CSPRNG unavailable");
        let seed = MlDsaSeed::from(seed_arr);
        let key = Box::new(MlDsaSigningKey::<MlDsa65>::from_seed(&seed));
        zeroize_slice(&mut seed_arr);
        Self {
            key_id: key_id.into(),
            issuer_id: issuer_id.into(),
            key: AuthoritySigningKey::MlDsa65(key),
        }
    }

    /// Hex-encoded 32-byte FIPS 204 ML-DSA-65 seed.
    pub fn ml_dsa_65_from_hex(
        key_id: impl Into<String>,
        issuer_id: impl Into<String>,
        seed_hex: &str,
    ) -> Result<Self, AuthorityError> {
        let mut bytes = hex_decode(seed_hex.trim())
            .ok_or_else(|| AuthorityError::Contract("ML-DSA-65 seed must be hex".into()))?;
        let res = Self::ml_dsa_65(key_id, issuer_id, &bytes);
        zeroize_slice(&mut bytes);
        res
    }

    /// Generates a matched hybrid `(ECDSA P-384, ML-DSA-65)` signer pair sharing `(key_id, issuer_id)`.
    pub fn generate_hybrid_pair(key_id: &str, issuer_id: &str) -> (Self, Self) {
        (
            Self::generate_ecdsa_p384(key_id, issuer_id),
            Self::generate_ml_dsa_65(key_id, issuer_id),
        )
    }

    /// Hex of the private material (48-byte P-384 scalar or 32-byte ML-DSA-65 seed).
    /// Never log or commit this value.
    pub fn export_secret_hex(&self) -> String {
        match &self.key {
            AuthoritySigningKey::EcdsaP384(key) => {
                let mut raw = key.to_bytes();
                let hex = hex_encode(&raw);
                zeroize_slice(raw.as_mut_slice());
                hex
            }
            AuthoritySigningKey::MlDsa65(key) => hex_encode(key.as_seed().as_slice()),
        }
    }

    pub fn alg(&self) -> &'static str {
        match &self.key {
            AuthoritySigningKey::EcdsaP384(_) => ALG_ECDSA_P384_SHA384,
            AuthoritySigningKey::MlDsa65(_) => ALG_ML_DSA_65,
        }
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn issuer_id(&self) -> &str {
        &self.issuer_id
    }

    /// The public half, ready to be placed in a Constitution's trust store.
    pub fn trusted_key(&self) -> TrustedAuthorityKey {
        let public_key = match &self.key {
            AuthoritySigningKey::EcdsaP384(key) => {
                hex_encode(VerifyingKey::from(key).to_sec1_point(true).as_bytes())
            }
            AuthoritySigningKey::MlDsa65(key) => hex_encode(&key.verifying_key().encode()),
        };
        TrustedAuthorityKey {
            key_id: self.key_id.clone(),
            issuer_id: self.issuer_id.clone(),
            alg: self.alg().into(),
            public_key,
        }
    }

    pub fn sign(&self, charter: &CharterEnvelope) -> Result<CharterSignature, AuthorityError> {
        if charter.attestation.issuer_id != self.issuer_id {
            return Err(AuthorityError::Contract(format!(
                "signer {} cannot sign a Charter issued by {}",
                self.issuer_id, charter.attestation.issuer_id
            )));
        }
        let message = charter_signing_message(charter, self.alg(), &self.key_id);
        self.sign_message(&message)
    }

    pub fn sign_delegation_grant(
        &self,
        grant: &DelegationGrant,
    ) -> Result<CharterSignature, AuthorityError> {
        if grant.delegator_id != self.issuer_id {
            return Err(AuthorityError::Contract(format!(
                "signer {} cannot sign a DelegationGrant issued by {}",
                self.issuer_id, grant.delegator_id
            )));
        }
        let message = delegation_grant_signing_message(grant, self.alg(), &self.key_id);
        self.sign_message(&message)
    }

    pub fn sign_revocation(
        &self,
        revocation: &RevocationRecord,
    ) -> Result<CharterSignature, AuthorityError> {
        if revocation.issuer_id != self.issuer_id {
            return Err(AuthorityError::Contract(format!(
                "signer {} cannot sign a RevocationRecord issued by {}",
                self.issuer_id, revocation.issuer_id
            )));
        }
        let message = revocation_signing_message(revocation, self.alg(), &self.key_id);
        self.sign_message(&message)
    }

    /// Signs a content digest under an explicit domain-separation label. Used for
    /// artifacts other than Charters (for example decision envelopes) that reuse the
    /// hybrid signature layout; see [`detached_signing_message`].
    pub fn sign_detached(
        &self,
        domain: &str,
        schema_version: &str,
        content_sha256: &str,
    ) -> Result<CharterSignature, AuthorityError> {
        let message = detached_signing_message(
            domain,
            schema_version,
            &self.issuer_id,
            content_sha256,
            self.alg(),
            &self.key_id,
        )?;
        self.sign_message(&message)
    }

    fn sign_message(&self, message: &[u8]) -> Result<CharterSignature, AuthorityError> {
        let signature_hex = match &self.key {
            AuthoritySigningKey::EcdsaP384(key) => {
                let signature: Signature = key.sign(message);
                hex_encode(&signature.to_bytes())
            }
            AuthoritySigningKey::MlDsa65(key) => {
                let sig = key
                    .expanded_key()
                    .sign_deterministic(message, &[])
                    .map_err(|_| AuthorityError::Contract("ML-DSA-65 signing failed".into()))?;
                hex_encode(&sig.encode())
            }
        };
        Ok(CharterSignature {
            alg: self.alg().into(),
            key_id: self.key_id.clone(),
            signature: signature_hex,
        })
    }
}

/// Raw deterministic FIPS 204 ML-DSA-65 signing helper for cross-implementation interoperability tests.
pub fn mldsa65_sign_raw(
    seed_32: &[u8],
    message: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), AuthorityError> {
    let signer = AuthoritySigner::ml_dsa_65("raw", "raw", seed_32)?;
    let pub_bytes = hex_decode(&signer.trusted_key().public_key)
        .ok_or_else(|| AuthorityError::Contract("internal public key encode failed".into()))?;
    let sig = signer.sign_message(message)?;
    let sig_bytes = hex_decode(&sig.signature)
        .ok_or_else(|| AuthorityError::Contract("internal signature encode failed".into()))?;
    Ok((pub_bytes, sig_bytes))
}

/// Raw FIPS 204 ML-DSA-65 verification helper for cross-implementation interoperability tests.
pub fn mldsa65_verify_raw(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(enc_vk) = EncodedVerifyingKey::<MlDsa65>::try_from(public_key) else {
        return false;
    };
    let vk = Box::new(MlDsaVerifyingKey::<MlDsa65>::decode(&enc_vk));
    let Ok(sig) = MlDsaSignature::<MlDsa65>::try_from(signature).map(Box::new) else {
        return false;
    };
    vk.verify_with_context(message, &[], &sig)
}

/// Canonical, language-neutral bytes covered by a Charter signature. Other implementations
/// (C#, JavaScript) must reproduce exactly this layout.
pub fn charter_signing_message(charter: &CharterEnvelope, alg: &str, key_id: &str) -> Vec<u8> {
    format!(
        "{CHARTER_SIGNATURE_DOMAIN}\nschemaVersion={}\nissuerId={}\ncontentSha256={}\nalg={alg}\nkeyId={key_id}\n",
        charter.schema_version, charter.attestation.issuer_id, charter.content_sha256
    )
    .into_bytes()
}

/// Canonical, language-neutral bytes covered by a DelegationGrant signature.
pub fn delegation_grant_signing_message(
    grant: &DelegationGrant,
    alg: &str,
    key_id: &str,
) -> Vec<u8> {
    let mut sorted_capabilities = grant.capabilities.clone();
    sorted_capabilities.sort_unstable();
    let capabilities_json =
        serde_json::to_string(&sorted_capabilities).expect("Vec<String> must serialize");
    let revoked_at = grant
        .revoked_at_epoch
        .map_or_else(|| "none".to_owned(), |epoch| epoch.to_string());
    format!(
        "{DELEGATION_GRANT_SIGNATURE_DOMAIN}\nid={}\ndelegatorId={}\ndelegateId={}\ncapabilities={capabilities_json}\nissuedAtEpoch={}\nexpiresAtEpoch={}\nrevokedAtEpoch={revoked_at}\nalg={alg}\nkeyId={key_id}\n",
        grant.id,
        grant.delegator_id,
        grant.delegate_id,
        grant.issued_at_epoch,
        grant.expires_at_epoch,
    )
    .into_bytes()
}

/// Canonical, language-neutral bytes covered by a RevocationRecord signature.
pub fn revocation_signing_message(
    revocation: &RevocationRecord,
    alg: &str,
    key_id: &str,
) -> Vec<u8> {
    let reason_json = serde_json::to_string(&revocation.reason).expect("String must serialize");
    format!(
        "{REVOCATION_SIGNATURE_DOMAIN}\nid={}\nsubjectId={}\nissuerId={}\nreason={reason_json}\nissuedAtEpoch={}\neffectiveAtEpoch={}\nalg={alg}\nkeyId={key_id}\n",
        revocation.id,
        revocation.subject_id,
        revocation.issuer_id,
        revocation.issued_at_epoch,
        revocation.effective_at_epoch,
    )
    .into_bytes()
}

/// Canonical bytes covered by a detached signature: the same line layout as a Charter
/// signature under a caller-chosen domain label. No field may contain a line break,
/// otherwise two different inputs could produce the same message.
pub fn detached_signing_message(
    domain: &str,
    schema_version: &str,
    issuer_id: &str,
    content_sha256: &str,
    alg: &str,
    key_id: &str,
) -> Result<Vec<u8>, AuthorityError> {
    for field in [
        domain,
        schema_version,
        issuer_id,
        content_sha256,
        alg,
        key_id,
    ] {
        if field.contains(['\n', '\r']) {
            return Err(AuthorityError::Contract(
                "signed fields must not contain line breaks".into(),
            ));
        }
    }
    Ok(format!(
        "{domain}\nschemaVersion={schema_version}\nissuerId={issuer_id}\ncontentSha256={content_sha256}\nalg={alg}\nkeyId={key_id}\n"
    )
    .into_bytes())
}

/// Verifies detached signatures produced by [`AuthoritySigner::sign_detached`]: every
/// required algorithm needs a valid signature from a trusted key of `issuer_id`.
pub fn verify_detached_signatures(
    kind: &str,
    domain: &str,
    schema_version: &str,
    issuer_id: &str,
    content_sha256: &str,
    signatures: &[CharterSignature],
    trust: &AuthorityTrustStore,
) -> Result<(), String> {
    let canonical = |alg: &str, key_id: &str| {
        detached_signing_message(
            domain,
            schema_version,
            issuer_id,
            content_sha256,
            alg,
            key_id,
        )
    };
    if signatures
        .iter()
        .any(|signature| canonical(&signature.alg, &signature.key_id).is_err())
    {
        return Err(format!("{kind} signature fields are not canonical"));
    }
    verify_signatures_for_issuer(kind, issuer_id, signatures, trust, |alg, key_id| {
        canonical(alg, key_id).expect("checked above")
    })
}

/// Returns `Ok(())` when every required algorithm has at least one valid signature from a trusted
/// key belonging to the Charter's issuer. The error is a human-readable reason.
pub fn verify_charter_signatures(
    charter: &CharterEnvelope,
    trust: &AuthorityTrustStore,
) -> Result<(), String> {
    verify_signatures_for_issuer(
        "Charter",
        &charter.attestation.issuer_id,
        &charter.signatures,
        trust,
        |alg, key_id| charter_signing_message(charter, alg, key_id),
    )
}

/// Returns `Ok(())` when every required algorithm has at least one valid signature from a trusted
/// key belonging to the DelegationGrant's delegator.
pub fn verify_delegation_grant_signatures(
    grant: &DelegationGrant,
    trust: &AuthorityTrustStore,
) -> Result<(), String> {
    verify_signatures_for_issuer(
        "DelegationGrant",
        &grant.delegator_id,
        &grant.signatures,
        trust,
        |alg, key_id| delegation_grant_signing_message(grant, alg, key_id),
    )
}

/// Returns `Ok(())` when every required algorithm has at least one valid signature from a trusted
/// key belonging to the RevocationRecord's issuer.
pub fn verify_revocation_signatures(
    revocation: &RevocationRecord,
    trust: &AuthorityTrustStore,
) -> Result<(), String> {
    verify_signatures_for_issuer(
        "RevocationRecord",
        &revocation.issuer_id,
        &revocation.signatures,
        trust,
        |alg, key_id| revocation_signing_message(revocation, alg, key_id),
    )
}

fn verify_signatures_for_issuer(
    kind: &str,
    issuer_id: &str,
    signatures: &[CharterSignature],
    trust: &AuthorityTrustStore,
    build_message: impl Fn(&str, &str) -> Vec<u8>,
) -> Result<(), String> {
    if trust.keys.is_empty() {
        return Err("the Constitution declares no trusted authority keys".into());
    }
    if signatures.is_empty() {
        return Err(format!("{kind} carries no authority signature"));
    }
    for alg in trust.effective_required_algs() {
        let satisfied = signatures
            .iter()
            .filter(|signature| signature.alg == alg)
            .any(|signature| {
                let message = build_message(&signature.alg, &signature.key_id);
                trust
                    .keys
                    .iter()
                    .filter(|key| {
                        key.key_id == signature.key_id
                            && key.alg == alg
                            && key.issuer_id == issuer_id
                    })
                    .any(|key| verify_message(&message, signature, key))
            });
        if !satisfied {
            return Err(format!(
                "no valid {alg} signature from a trusted key of issuer {issuer_id}"
            ));
        }
    }
    Ok(())
}

fn verify_message(message: &[u8], signature: &CharterSignature, key: &TrustedAuthorityKey) -> bool {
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
            let Some(raw) = hex_decode(&signature.signature) else {
                return false;
            };
            mldsa65_verify_raw(&public, message, &raw)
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
