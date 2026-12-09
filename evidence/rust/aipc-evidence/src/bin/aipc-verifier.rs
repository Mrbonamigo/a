use std::{
    env, fs,
    path::{Path, PathBuf},
    process,
};

use aipc_evidence::{
    ALG_ECDSA_P384_SHA384, ALG_ML_DSA_65, EvidenceEnvelope, EvidenceLedger, LedgerEntry,
    ProofBundle, TrustedVerifierKey, VerifierKind, VerifierSigner, VerifierTrustStore,
    issue_hybrid_attestation, issue_hybrid_checkpoint,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

const KEY_FILE_SCHEMA_VERSION_V3: &str = "aipc.verifier-key.v3";
const KEY_FILE_SCHEMA_VERSION_V2: &str = "aipc.verifier-key.v2";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerifierKeyEntryV3 {
    alg: String,
    secret_hex: String,
    public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerifierKeyFileV3 {
    schema_version: String,
    key_id: String,
    verifier_id: String,
    verifier_type: String,
    kind: VerifierKind,
    keys: Vec<VerifierKeyEntryV3>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerifierKeyFileV2 {
    schema_version: String,
    key_id: String,
    verifier_id: String,
    verifier_type: String,
    kind: VerifierKind,
    alg: String,
    secret_scalar_hex: String,
    public_key: String,
}

fn load_key_file(path: &Path) -> Result<(Vec<VerifierSigner>, Vec<TrustedVerifierKey>), String> {
    let raw = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let value: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
    let schema = value
        .get("schemaVersion")
        .and_then(|v| v.as_str())
        .unwrap_or_default();

    if schema == KEY_FILE_SCHEMA_VERSION_V3 {
        let file: VerifierKeyFileV3 =
            serde_json::from_value(value).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut signers = Vec::with_capacity(file.keys.len());
        let mut trusted = Vec::with_capacity(file.keys.len());
        for entry in file.keys {
            let signer = match entry.alg.as_str() {
                ALG_ECDSA_P384_SHA384 => VerifierSigner::ecdsa_p384_from_hex(
                    &file.key_id,
                    &file.verifier_id,
                    &file.verifier_type,
                    file.kind,
                    &entry.secret_hex,
                ),
                ALG_ML_DSA_65 => VerifierSigner::ml_dsa_65_from_hex(
                    &file.key_id,
                    &file.verifier_id,
                    &file.verifier_type,
                    file.kind,
                    &entry.secret_hex,
                ),
                other => return Err(format!("unsupported verifier key algorithm: {other}")),
            }
            .map_err(|e| e.to_string())?;
            trusted.push(signer.trusted_key());
            signers.push(signer);
        }
        return Ok((signers, trusted));
    }

    if schema == KEY_FILE_SCHEMA_VERSION_V2 {
        let file: VerifierKeyFileV2 =
            serde_json::from_value(value).map_err(|e| format!("{}: {e}", path.display()))?;
        if file.alg != ALG_ECDSA_P384_SHA384 {
            return Err(format!("unsupported key algorithm: {}", file.alg));
        }
        let signer = VerifierSigner::ecdsa_p384_from_hex(
            &file.key_id,
            &file.verifier_id,
            &file.verifier_type,
            file.kind,
            &file.secret_scalar_hex,
        )
        .map_err(|e| e.to_string())?;
        let trusted = signer.trusted_key();
        return Ok((vec![signer], vec![trusted]));
    }

    Err(format!("unsupported key file schemaVersion: {schema}"))
}

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err(usage());
    };
    match cmd {
        "keygen" => cmd_keygen(&args[1..]),
        "export-trust" => cmd_export_trust(&args[1..]),
        "attest" => cmd_attest(&args[1..]),
        "checkpoint" => cmd_checkpoint(&args[1..]),
        _ => Err(usage()),
    }
}

fn usage() -> String {
    "usage: aipc-verifier <keygen|export-trust|attest|checkpoint> [options]".into()
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let key_id = required_flag(args, "--key-id")?;
    let verifier_id = required_flag(args, "--verifier-id")?;
    let verifier_type = required_flag(args, "--verifier-type")?;
    let kind = match optional_flag(args, "--kind")
        .as_deref()
        .unwrap_or("independent")
    {
        "independent" => VerifierKind::Independent,
        "internal" => VerifierKind::Internal,
        "enforcement_self" => VerifierKind::EnforcementSelf,
        other => return Err(format!("unknown verifier kind: {other}")),
    };
    let out_path = PathBuf::from(required_flag(args, "--out")?);

    let (p384_signer, mldsa_signer) =
        VerifierSigner::generate_hybrid_pair(&key_id, &verifier_id, &verifier_type, kind);
    let p384_trusted = p384_signer.trusted_key();
    let mldsa_trusted = mldsa_signer.trusted_key();
    let key_file = VerifierKeyFileV3 {
        schema_version: KEY_FILE_SCHEMA_VERSION_V3.into(),
        key_id,
        verifier_id,
        verifier_type,
        kind,
        keys: vec![
            VerifierKeyEntryV3 {
                alg: p384_trusted.alg.clone(),
                secret_hex: p384_signer.export_secret_hex(),
                public_key: p384_trusted.public_key.clone(),
            },
            VerifierKeyEntryV3 {
                alg: mldsa_trusted.alg.clone(),
                secret_hex: mldsa_signer.export_secret_hex(),
                public_key: mldsa_trusted.public_key.clone(),
            },
        ],
    };
    write_json_file(&out_path, &key_file)?;
    println!(
        "{}",
        serde_json::to_string(&json!({
            "ok": true,
            "keyPath": out_path,
            "trustedKeys": [p384_trusted, mldsa_trusted]
        }))
        .map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_export_trust(args: &[String]) -> Result<(), String> {
    let key_files = multi_flag(args, "--key-file");
    if key_files.is_empty() {
        return Err("at least one --key-file <path> is required".into());
    }
    let mut required_algs = multi_flag(args, "--required-alg");
    if required_algs.is_empty() {
        required_algs = vec![ALG_ECDSA_P384_SHA384.into(), ALG_ML_DSA_65.into()];
    }
    let mut keys = Vec::new();
    for path in key_files {
        let (_, trusted) = load_key_file(Path::new(&path))?;
        keys.extend(trusted);
    }
    let store = VerifierTrustStore {
        keys,
        required_algs,
    };
    store.validate_public_only().map_err(|e| e.to_string())?;
    if let Some(out) = optional_flag(args, "--out") {
        write_json_file(Path::new(&out), &store)?;
        println!(
            "{}",
            serde_json::to_string(
                &json!({ "ok": true, "trustFile": out, "keyCount": store.keys.len() })
            )
            .map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(&store).map_err(|e| e.to_string())?
        );
    }
    Ok(())
}

fn cmd_attest(args: &[String]) -> Result<(), String> {
    let key_path = PathBuf::from(required_flag(args, "--key-file")?);
    let evidence_path = PathBuf::from(required_flag(args, "--evidence")?);
    let attestation_id = required_flag(args, "--attestation-id")?;
    let issued_at = match optional_flag(args, "--issued-at") {
        Some(raw) => raw
            .parse::<i64>()
            .map_err(|_| "--issued-at must be an integer")?,
        None => now_epoch(),
    };
    let expires_at = match optional_flag(args, "--expires-at") {
        Some(raw) => raw
            .parse::<i64>()
            .map_err(|_| "--expires-at must be an integer")?,
        None => {
            let ttl = match optional_flag(args, "--ttl") {
                Some(raw) => raw.parse::<i64>().map_err(|_| "--ttl must be an integer")?,
                None => 3600,
            };
            issued_at + ttl
        }
    };

    let (signers, _) = load_key_file(&key_path)?;
    let refs: Vec<&VerifierSigner> = signers.iter().collect();
    let evidence = read_evidence_envelope(&evidence_path)?;
    let attestation =
        issue_hybrid_attestation(&refs, attestation_id, &evidence, issued_at, expires_at)
            .map_err(|e| e.to_string())?;

    if let Some(out) = optional_flag(args, "--out") {
        write_json_file(Path::new(&out), &attestation)?;
    }
    println!(
        "{}",
        serde_json::to_string(&attestation).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn cmd_checkpoint(args: &[String]) -> Result<(), String> {
    let key_path = PathBuf::from(required_flag(args, "--key-file")?);
    let ledger_path = PathBuf::from(required_flag(args, "--ledger")?);
    let issued_at = match optional_flag(args, "--issued-at") {
        Some(raw) => raw
            .parse::<i64>()
            .map_err(|_| "--issued-at must be an integer")?,
        None => now_epoch(),
    };

    let (signers, _) = load_key_file(&key_path)?;
    let refs: Vec<&VerifierSigner> = signers.iter().collect();
    let ledger = read_evidence_ledger(&ledger_path)?;
    let checkpoint =
        issue_hybrid_checkpoint(&refs, &ledger, issued_at).map_err(|e| e.to_string())?;

    if let Some(out) = optional_flag(args, "--out") {
        write_json_file(Path::new(&out), &checkpoint)?;
    }
    println!(
        "{}",
        serde_json::to_string(&checkpoint).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn read_evidence_envelope(path: &Path) -> Result<EvidenceEnvelope, String> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if let Ok(entry) = serde_json::from_slice::<LedgerEntry>(&bytes) {
        return Ok(entry.envelope);
    }
    serde_json::from_slice::<EvidenceEnvelope>(&bytes).map_err(|e| {
        format!(
            "{}: expected EvidenceEnvelope or LedgerEntry ({e})",
            path.display()
        )
    })
}

fn read_evidence_ledger(path: &Path) -> Result<EvidenceLedger, String> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if let Ok(ledger) = serde_json::from_slice::<EvidenceLedger>(&bytes) {
        return Ok(ledger);
    }
    if let Ok(bundle) = serde_json::from_slice::<ProofBundle>(&bytes) {
        return Ok(EvidenceLedger {
            entries: bundle.entries,
        });
    }
    Err(format!(
        "{}: expected EvidenceLedger or ProofBundle",
        path.display()
    ))
}

fn write_json_file(path: &Path, value: &impl Serialize) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    fs::write(path, format!("{text}\n")).map_err(|e| e.to_string())
}

fn required_flag(args: &[String], name: &str) -> Result<String, String> {
    optional_flag(args, name).ok_or_else(|| format!("missing required option {name}"))
}

fn optional_flag(args: &[String], name: &str) -> Option<String> {
    let mut index = 0;
    while index + 1 < args.len() {
        if args[index] == name {
            return Some(args[index + 1].clone());
        }
        index += 1;
    }
    None
}

fn multi_flag(args: &[String], name: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut index = 0;
    while index + 1 < args.len() {
        if args[index] == name {
            values.push(args[index + 1].clone());
            index += 2;
        } else {
            index += 1;
        }
    }
    values
}

fn now_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default()
}
