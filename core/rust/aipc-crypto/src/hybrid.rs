//! The asymmetric half of AIPC signatures: ECDSA P-384 and FIPS 204 ML-DSA-65 keys, the
//! line-framed messages they sign, and verification. Charters, grants, revocations,
//! decisions, evidence attestations and ledger checkpoints all sign through this module, so
//! there is one implementation to review and nothing to drift between crates.

use ml_dsa::{
    EncodedVerifyingKey, Keypair, MlDsa65, Seed as MlDsaSeed, Signature as MlDsaSignature,
    SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use p384::ecdsa::signature::{Signer, Verifier};
use p384::ecdsa::{Signature, SigningKey, VerifyingKey};
use zeroize::Zeroize;

use crate::{hex_decode, hex_encode};

pub const ALG_ECDSA_P384_SHA384: &str = "ecdsa-p384-sha384";
pub const ALG_ML_DSA_65: &str = "ml-dsa-65";

/// Why a key could not be built or a message could not be framed or signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridError(pub String);

impl std::fmt::Display for HybridError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for HybridError {}

fn error(message: &str) -> HybridError {
    HybridError(message.into())
}

/// Bytes a signature covers: `domain`, then one `name=value` line per field, each ending in
/// `\n`. No domain, name or value may contain a line break: otherwise two different inputs
/// could frame to the same bytes (`a="x\nb=y"` against `a="x", b="y"`). Every signed message
/// in AIPC is built here, so the rule cannot be applied to some message kinds and not others.
pub fn signing_message(domain: &str, fields: &[(&str, &str)]) -> Result<Vec<u8>, HybridError> {
    let breaks = |text: &str| text.contains(['\n', '\r']);
    if breaks(domain)
        || fields
            .iter()
            .any(|(name, value)| breaks(name) || breaks(value))
    {
        return Err(error("signed fields must not contain line breaks"));
    }
    let mut message = String::with_capacity(
        domain.len()
            + 1
            + fields
                .iter()
                .map(|(n, v)| n.len() + v.len() + 2)
                .sum::<usize>(),
    );
    message.push_str(domain);
    message.push('\n');
    for (name, value) in fields {
        message.push_str(name);
        message.push('=');
        message.push_str(value);
        message.push('\n');
    }
    Ok(message.into_bytes())
}

/// A private signing key of one of the two algorithms. Never logged: `Debug` is redacted.
pub enum HybridSigningKey {
    EcdsaP384(SigningKey),
    MlDsa65(Box<MlDsaSigningKey<MlDsa65>>),
}

impl std::fmt::Debug for HybridSigningKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "HybridSigningKey({}, <redacted>)", self.alg())
    }
}

impl HybridSigningKey {
    /// `secret_scalar`: the 48-byte big-endian P-384 private scalar.
    pub fn ecdsa_p384(secret_scalar: &[u8]) -> Result<Self, HybridError> {
        SigningKey::from_slice(secret_scalar)
            .map(Self::EcdsaP384)
            .map_err(|_| error("signing key must be a valid 48-byte P-384 scalar"))
    }

    /// `seed`: the 32-byte FIPS 204 ML-DSA-65 seed.
    pub fn ml_dsa_65(seed: &[u8]) -> Result<Self, HybridError> {
        let mut seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| error("ML-DSA-65 signing seed must be exactly 32 bytes"))?;
        let key = MlDsaSigningKey::<MlDsa65>::from_seed(&MlDsaSeed::from(seed));
        seed.zeroize();
        Ok(Self::MlDsa65(Box::new(key)))
    }

    /// Builds a key from the hex that [`Self::export_secret_hex`] writes.
    pub fn from_secret_hex(alg: &str, secret_hex: &str) -> Result<Self, HybridError> {
        let mut bytes =
            hex_decode(secret_hex.trim()).ok_or_else(|| error("secret key must be hex"))?;
        let key = match alg {
            ALG_ECDSA_P384_SHA384 => Self::ecdsa_p384(&bytes),
            ALG_ML_DSA_65 => Self::ml_dsa_65(&bytes),
            other => Err(HybridError(format!(
                "unsupported signature algorithm: {other}"
            ))),
        };
        bytes.zeroize();
        key
    }

    /// A fresh key from the operating system's CSPRNG.
    pub fn generate(alg: &str) -> Result<Self, HybridError> {
        match alg {
            ALG_ECDSA_P384_SHA384 => loop {
                let mut scalar = [0u8; 48];
                getrandom::fill(&mut scalar).expect("operating system CSPRNG unavailable");
                let candidate = Self::ecdsa_p384(&scalar);
                scalar.zeroize();
                if let Ok(key) = candidate {
                    return Ok(key);
                }
            },
            ALG_ML_DSA_65 => {
                let mut seed = [0u8; 32];
                getrandom::fill(&mut seed).expect("operating system CSPRNG unavailable");
                let key = Self::ml_dsa_65(&seed);
                seed.zeroize();
                key
            }
            other => Err(HybridError(format!(
                "unsupported signature algorithm: {other}"
            ))),
        }
    }

    pub fn alg(&self) -> &'static str {
        match self {
            Self::EcdsaP384(_) => ALG_ECDSA_P384_SHA384,
            Self::MlDsa65(_) => ALG_ML_DSA_65,
        }
    }

    /// Hex of the private material (48-byte scalar or 32-byte seed). Never log or commit it.
    pub fn export_secret_hex(&self) -> String {
        match self {
            Self::EcdsaP384(key) => {
                let mut raw = key.to_bytes();
                let hex = hex_encode(&raw);
                raw.as_mut_slice().zeroize();
                hex
            }
            Self::MlDsa65(key) => hex_encode(key.as_seed().as_slice()),
        }
    }

    /// Public key as lowercase hex: 49-byte SEC1 compressed point, or 1952-byte ML-DSA-65 key.
    pub fn public_key_hex(&self) -> String {
        match self {
            Self::EcdsaP384(key) => {
                hex_encode(VerifyingKey::from(key).to_sec1_point(true).as_bytes())
            }
            Self::MlDsa65(key) => hex_encode(&key.verifying_key().encode()),
        }
    }

    /// Signature as lowercase hex: ECDSA `r || s` (96 bytes), or deterministic ML-DSA-65 with
    /// an empty context (3309 bytes).
    pub fn sign(&self, message: &[u8]) -> Result<String, HybridError> {
        match self {
            Self::EcdsaP384(key) => {
                let signature: Signature = key.sign(message);
                Ok(hex_encode(&signature.to_bytes()))
            }
            Self::MlDsa65(key) => key
                .expanded_key()
                .sign_deterministic(message, &[])
                .map(|signature| hex_encode(&signature.encode()))
                .map_err(|_| error("ML-DSA-65 signing failed")),
        }
    }
}

/// Checks that `public_key_hex` decodes as a key of `alg`.
pub fn validate_public_key(alg: &str, public_key_hex: &str) -> Result<(), HybridError> {
    let raw = hex_decode(public_key_hex).ok_or_else(|| error("public key must be hex"))?;
    match alg {
        ALG_ECDSA_P384_SHA384 => VerifyingKey::from_sec1_bytes(&raw)
            .map(|_| ())
            .map_err(|_| error("invalid P-384 SEC1 public key")),
        ALG_ML_DSA_65 => EncodedVerifyingKey::<MlDsa65>::try_from(raw.as_slice())
            .map(|_| ())
            .map_err(|_| error("invalid ML-DSA-65 public key length")),
        other => Err(HybridError(format!(
            "unsupported signature algorithm: {other}"
        ))),
    }
}

/// True when `signature_hex` is a valid `alg` signature over `message` by `public_key_hex`.
/// Malformed input of any kind is `false`, never a panic.
pub fn verify(alg: &str, public_key_hex: &str, message: &[u8], signature_hex: &str) -> bool {
    let (Some(public), Some(raw)) = (hex_decode(public_key_hex), hex_decode(signature_hex)) else {
        return false;
    };
    match alg {
        ALG_ECDSA_P384_SHA384 => {
            let (Ok(key), Ok(signature)) = (
                VerifyingKey::from_sec1_bytes(&public),
                Signature::from_slice(&raw),
            ) else {
                return false;
            };
            key.verify(message, &signature).is_ok()
        }
        ALG_ML_DSA_65 => mldsa65_verify_raw(&public, message, &raw),
        _ => false,
    }
}

/// Raw FIPS 204 ML-DSA-65 verification (empty context), for interoperability tests.
pub fn mldsa65_verify_raw(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(encoded) = EncodedVerifyingKey::<MlDsa65>::try_from(public_key) else {
        return false;
    };
    let key = Box::new(MlDsaVerifyingKey::<MlDsa65>::decode(&encoded));
    let Ok(signature) = MlDsaSignature::<MlDsa65>::try_from(signature).map(Box::new) else {
        return false;
    };
    key.verify_with_context(message, &[], &signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_refuses_line_breaks_anywhere() {
        assert_eq!(
            signing_message("d", &[("a", "x"), ("b", "y")]).unwrap(),
            b"d\na=x\nb=y\n"
        );
        // The collision the rule exists for: both would frame to "d\na=x\nb=y\n".
        assert!(signing_message("d", &[("a", "x\nb=y")]).is_err());
        assert!(signing_message("d\n", &[]).is_err());
        assert!(signing_message("d", &[("a\r", "x")]).is_err());
        assert!(signing_message("d", &[("a", "x\r")]).is_err());
    }

    #[test]
    fn both_algorithms_sign_verify_and_round_trip_their_secret() {
        for alg in [ALG_ECDSA_P384_SHA384, ALG_ML_DSA_65] {
            let key = HybridSigningKey::generate(alg).unwrap();
            let public = key.public_key_hex();
            validate_public_key(alg, &public).unwrap();
            let signature = key.sign(b"message").unwrap();
            assert!(verify(alg, &public, b"message", &signature));
            assert!(!verify(alg, &public, b"other", &signature));
            let restored =
                HybridSigningKey::from_secret_hex(alg, &key.export_secret_hex()).unwrap();
            assert_eq!(restored.public_key_hex(), public);
            assert!(!format!("{key:?}").contains(&key.export_secret_hex()));
        }
        assert!(!verify(ALG_ML_DSA_65, "zz", b"m", "00"));
        assert!(!verify("hmac-sha256", "00", b"m", "00"));
    }
}
