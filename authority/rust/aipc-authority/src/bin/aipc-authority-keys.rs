//! Authority key management and hybrid Charter signing (ECDSA P-384 + ML-DSA-65).
//!
//!   aipc-authority-keys keygen <issuer-id> <key-id> <secret-out> <trust-out>
//!   aipc-authority-keys rotate <current-secret> <new-key-id> <new-secret-out> <trust-file>
//!   aipc-authority-keys retire <trust-file> <key-id>
//!   aipc-authority-keys sign   <secret-file> <issuer-id> <key-id>   < charter.json > signed.json
//!   aipc-authority-keys verify <trust-file> [now-epoch]             < charter.json
//!   aipc-authority-keys mldsa65-sign-raw <seed-hex> <message-hex>
//!   aipc-authority-keys mldsa65-verify-raw <pubkey-hex> <message-hex> <signature-hex>
//!
//! The secret file holds private key material and must stay on the issuing side, outside the
//! repository. The trust file holds public keys only and is what nodes load through
//! AIPC_AUTHORITY_TRUST_FILE.
//!
//! `rotate` creates the successor of a key for the same issuer and adds its public keys to the
//! trust file next to the old ones, so what the old key signed stays verifiable. `retire`
//! removes a key id from the trust file: from then on nothing it signed is accepted, which is
//! what a compromised key needs and what an old key gets when its retention period ends.

use std::{env, fs, io::Read, io::Write, path::Path, process::ExitCode};

use aipc_authority::{
    ALG_ECDSA_P384_SHA384, ALG_ML_DSA_65, AuthoritySigner, AuthorityTrustStore, CharterEnvelope,
    ConstitutionAuthorityPolicy, mldsa65_sign_raw, mldsa65_verify_raw, verify_charter,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

const KEY_BUNDLE_SCHEMA_VERSION: &str = "aipc.authority-key-bundle.v2";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuthorityKeyBundle {
    schema_version: String,
    issuer_id: String,
    key_id: String,
    ecdsa_p384_secret_hex: String,
    ml_dsa_65_seed_hex: String,
}

fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let result = match arguments
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["keygen", issuer, key_id, secret_out, trust_out] => {
            keygen(issuer, key_id, secret_out, trust_out)
        }
        ["rotate", current_secret, new_key_id, secret_out, trust_file] => {
            rotate(current_secret, new_key_id, secret_out, trust_file)
        }
        ["retire", trust_file, key_id] => retire(trust_file, key_id),
        ["sign", secret_file, issuer, key_id] => sign(secret_file, issuer, key_id),
        ["verify", trust_file] => verify(trust_file, None),
        ["verify", trust_file, now] => now
            .parse()
            .map_err(|_| "now-epoch must be an integer".to_string())
            .and_then(|now| verify(trust_file, Some(now))),
        ["mldsa65-sign-raw", seed_hex, msg_hex] => cmd_mldsa65_sign_raw(seed_hex, msg_hex),
        ["mldsa65-verify-raw", pub_hex, msg_hex, sig_hex] => {
            cmd_mldsa65_verify_raw(pub_hex, msg_hex, sig_hex)
        }
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(code) => code,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(64)
        }
    }
}

const USAGE: &str = "usage:\n  aipc-authority-keys keygen <issuer-id> <key-id> <secret-out> <trust-out>\n  aipc-authority-keys rotate <current-secret> <new-key-id> <new-secret-out> <trust-file>\n  aipc-authority-keys retire <trust-file> <key-id>\n  aipc-authority-keys sign <secret-file> <issuer-id> <key-id> < charter.json\n  aipc-authority-keys verify <trust-file> [now-epoch] < charter.json\n  aipc-authority-keys mldsa65-sign-raw <seed-hex> <message-hex>\n  aipc-authority-keys mldsa65-verify-raw <pubkey-hex> <message-hex> <signature-hex>";

fn keygen(
    issuer: &str,
    key_id: &str,
    secret_out: &str,
    trust_out: &str,
) -> Result<ExitCode, String> {
    let (p384_signer, mldsa_signer) = AuthoritySigner::generate_hybrid_pair(key_id, issuer);
    let bundle = AuthorityKeyBundle {
        schema_version: KEY_BUNDLE_SCHEMA_VERSION.into(),
        issuer_id: issuer.into(),
        key_id: key_id.into(),
        ecdsa_p384_secret_hex: p384_signer.export_secret_hex(),
        ml_dsa_65_seed_hex: mldsa_signer.export_secret_hex(),
    };
    let mut secret = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(secret_out)
        .map_err(|error| {
            format!("refusing to write {secret_out}: {error} (existing keys are never overwritten)")
        })?;
    let serialized_bundle =
        serde_json::to_string_pretty(&bundle).map_err(|error| error.to_string())?;
    secret
        .write_all(format!("{serialized_bundle}\n").as_bytes())
        .map_err(|error| error.to_string())?;
    let mut trust = if Path::new(trust_out).exists() {
        serde_json::from_str::<AuthorityTrustStore>(
            &fs::read_to_string(trust_out).map_err(|error| error.to_string())?,
        )
        .map_err(|error| format!("existing trust file is invalid: {error}"))?
    } else {
        AuthorityTrustStore::default()
    };
    if trust.keys.iter().any(|key| key.key_id == key_id) {
        return Err(format!("trust file already has key id {key_id}"));
    }
    trust.keys.push(p384_signer.trusted_key());
    trust.keys.push(mldsa_signer.trusted_key());
    if trust.required_algs.is_empty() {
        trust.required_algs = vec![ALG_ECDSA_P384_SHA384.into(), ALG_ML_DSA_65.into()];
    }
    fs::write(
        trust_out,
        serde_json::to_vec_pretty(&trust).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;
    eprintln!(
        "hybrid secret key bundle written to {secret_out} (keep it off verifiers and out of the repository)"
    );
    eprintln!("public keys added to {trust_out}");
    Ok(ExitCode::SUCCESS)
}

fn rotate(
    current_secret: &str,
    new_key_id: &str,
    secret_out: &str,
    trust_file: &str,
) -> Result<ExitCode, String> {
    let raw = fs::read_to_string(current_secret)
        .map_err(|error| format!("cannot read {current_secret}: {error}"))?;
    let current: AuthorityKeyBundle = serde_json::from_str(raw.trim())
        .map_err(|error| format!("invalid authority key bundle JSON: {error}"))?;
    if current.schema_version != KEY_BUNDLE_SCHEMA_VERSION {
        return Err(format!(
            "unsupported authority key bundle schemaVersion: {}",
            current.schema_version
        ));
    }
    if current.key_id == new_key_id {
        return Err(format!("the new key id must differ from {new_key_id}"));
    }
    // The current key must stay verifiable after the rotation. If the trust file does not
    // know it yet (or does not exist), its public keys are derived from the secret and added.
    let current_signers = load_signers_from_secret(&raw, &current.issuer_id, &current.key_id)?;
    let mut trust = if Path::new(trust_file).exists() {
        serde_json::from_str::<AuthorityTrustStore>(
            &fs::read_to_string(trust_file).map_err(|error| error.to_string())?,
        )
        .map_err(|error| format!("existing trust file is invalid: {error}"))?
    } else {
        AuthorityTrustStore::default()
    };
    if trust.keys.iter().any(|key| key.key_id == new_key_id) {
        return Err(format!("trust file already has key id {new_key_id}"));
    }
    if Path::new(secret_out).exists() {
        return Err(format!(
            "refusing to write {secret_out}: it exists (existing keys are never overwritten)"
        ));
    }
    let mut carried = 0;
    for signer in &current_signers {
        let public = signer.trusted_key();
        match trust
            .keys
            .iter()
            .find(|key| key.key_id == public.key_id && key.alg == public.alg)
        {
            Some(known) if known.public_key != public.public_key => {
                return Err(format!(
                    "trust file lists key id {} with a different {} public key than {current_secret} holds",
                    public.key_id, public.alg
                ));
            }
            Some(_) => {}
            None => {
                trust.keys.push(public);
                carried += 1;
            }
        }
    }
    if trust.required_algs.is_empty() {
        trust.required_algs = vec![ALG_ECDSA_P384_SHA384.into(), ALG_ML_DSA_65.into()];
    }
    if carried > 0 {
        fs::write(
            trust_file,
            serde_json::to_vec_pretty(&trust).map_err(|error| error.to_string())?,
        )
        .map_err(|error| error.to_string())?;
    }
    keygen(&current.issuer_id, new_key_id, secret_out, trust_file)?;
    eprintln!(
        "rotated {} of {}: {new_key_id} is the successor; {} stays in {trust_file} so earlier signatures verify",
        current.key_id, current.issuer_id, current.key_id
    );
    eprintln!(
        "order of deployment: distribute {trust_file} to every verifier first, then switch signers to {secret_out}, then destroy {current_secret}"
    );
    Ok(ExitCode::SUCCESS)
}

fn retire(trust_file: &str, key_id: &str) -> Result<ExitCode, String> {
    let mut trust: AuthorityTrustStore = serde_json::from_str(
        &fs::read_to_string(trust_file)
            .map_err(|error| format!("cannot read {trust_file}: {error}"))?,
    )
    .map_err(|error| format!("invalid trust file: {error}"))?;
    let before = trust.keys.len();
    let issuers: Vec<String> = trust
        .keys
        .iter()
        .filter(|key| key.key_id == key_id)
        .map(|key| key.issuer_id.clone())
        .collect();
    if issuers.is_empty() {
        return Err(format!("trust file has no key id {key_id}"));
    }
    trust.keys.retain(|key| key.key_id != key_id);
    // Retiring the last key of an issuer would leave it unable to be verified at all; that is
    // a decommission, not a rotation, and is not done by accident.
    for issuer in &issuers {
        if !trust.keys.iter().any(|key| &key.issuer_id == issuer) {
            return Err(format!(
                "{key_id} is the only key of {issuer}; rotate first, then retire"
            ));
        }
    }
    fs::write(
        trust_file,
        serde_json::to_vec_pretty(&trust).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;
    eprintln!(
        "retired {key_id}: {} public keys removed from {trust_file}; nothing it signed is accepted once verifiers load this file",
        before - trust.keys.len()
    );
    Ok(ExitCode::SUCCESS)
}

fn sign(secret_file: &str, issuer: &str, key_id: &str) -> Result<ExitCode, String> {
    let raw = fs::read_to_string(secret_file)
        .map_err(|error| format!("cannot read {secret_file}: {error}"))?;
    let signers = load_signers_from_secret(&raw, issuer, key_id)?;
    let mut charter = read_charter()?;
    for signer in &signers {
        charter
            .add_signature(signer)
            .map_err(|error| error.to_string())?;
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&charter).map_err(|error| error.to_string())?
    );
    Ok(ExitCode::SUCCESS)
}

fn load_signers_from_secret(
    raw: &str,
    issuer: &str,
    key_id: &str,
) -> Result<Vec<AuthoritySigner>, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        let bundle: AuthorityKeyBundle = serde_json::from_str(trimmed)
            .map_err(|error| format!("invalid authority key bundle JSON: {error}"))?;
        if bundle.schema_version != KEY_BUNDLE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported authority key bundle schemaVersion: {}",
                bundle.schema_version
            ));
        }
        if bundle.issuer_id != issuer || bundle.key_id != key_id {
            return Err(format!(
                "key bundle identity ({}, {}) does not match ({issuer}, {key_id})",
                bundle.issuer_id, bundle.key_id
            ));
        }
        let p384 =
            AuthoritySigner::ecdsa_p384_from_hex(key_id, issuer, &bundle.ecdsa_p384_secret_hex)
                .map_err(|e| e.to_string())?;
        let mldsa = AuthoritySigner::ml_dsa_65_from_hex(key_id, issuer, &bundle.ml_dsa_65_seed_hex)
            .map_err(|e| e.to_string())?;
        return Ok(vec![p384, mldsa]);
    }
    let p384 = AuthoritySigner::ecdsa_p384_from_hex(key_id, issuer, trimmed)
        .map_err(|error| error.to_string())?;
    Ok(vec![p384])
}

fn verify(trust_file: &str, now: Option<i64>) -> Result<ExitCode, String> {
    let trust: AuthorityTrustStore = serde_json::from_str(
        &fs::read_to_string(trust_file)
            .map_err(|error| format!("cannot read {trust_file}: {error}"))?,
    )
    .map_err(|error| format!("invalid trust file: {error}"))?;
    let charter = read_charter()?;
    let now = now.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs() as i64)
            .unwrap_or_default()
    });
    let constitution = ConstitutionAuthorityPolicy {
        trusted_authorities: trust,
        ..ConstitutionAuthorityPolicy::default()
    };
    let result = verify_charter(&charter, None, now, &constitution);
    println!(
        "{}",
        serde_json::to_string_pretty(&result).map_err(|error| error.to_string())?
    );
    Ok(if result.verifiable {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn cmd_mldsa65_sign_raw(seed_hex: &str, msg_hex: &str) -> Result<ExitCode, String> {
    let seed = hex_decode(seed_hex.trim()).ok_or("seed-hex must be valid hex")?;
    let msg = hex_decode(msg_hex.trim()).ok_or("message-hex must be valid hex")?;
    let (pk, sig) = mldsa65_sign_raw(&seed, &msg).map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string(&json!({
            "publicKeyHex": hex_encode(&pk),
            "signatureHex": hex_encode(&sig),
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(ExitCode::SUCCESS)
}

fn cmd_mldsa65_verify_raw(pub_hex: &str, msg_hex: &str, sig_hex: &str) -> Result<ExitCode, String> {
    let pk = hex_decode(pub_hex.trim()).ok_or("pubkey-hex must be valid hex")?;
    let msg = hex_decode(msg_hex.trim()).ok_or("message-hex must be valid hex")?;
    let sig = hex_decode(sig_hex.trim()).ok_or("signature-hex must be valid hex")?;
    let ok = mldsa65_verify_raw(&pk, &msg, &sig);
    println!(
        "{}",
        serde_json::to_string(&json!({ "valid": ok })).map_err(|e| e.to_string())?
    );
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn read_charter() -> Result<CharterEnvelope, String> {
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .map_err(|error| error.to_string())?;
    serde_json::from_str(&input).map_err(|error| format!("invalid Charter JSON: {error}"))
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
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16)? as u8;
            let lo = (pair[1] as char).to_digit(16)? as u8;
            Some((hi << 4) | lo)
        })
        .collect()
}
