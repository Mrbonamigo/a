use std::{
    env, fs,
    path::{Path, PathBuf},
    process,
};

use aipc_evidence::{
    EvidenceLedger, LedgerCheckpoint, ProofBundle, VerifierTrustStore,
    verify_proof_bundle_with_anchor,
};
use serde_json::json;

fn main() {
    if let Err(error) = run() {
        println!(
            "{}",
            serde_json::to_string(&json!({ "ok": false, "error": error }))
                .expect("failure response is serializable")
        );
        process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let arguments: Vec<String> = env::args().skip(1).collect();
    match arguments.first().map(String::as_str) {
        Some("verify-bundle") => {
            let path = required_path(&arguments)?;
            let bundle: ProofBundle = read_json(&path)?;
            let trust = load_verifier_trust()?;
            let anchor = load_optional_anchor()?;
            let anchor_ref = anchor.as_ref().map(|(cp, tr)| (cp, tr));
            let now = env::var("AIPC_EVIDENCE_VERIFY_AT_EPOCH")
                .ok()
                .and_then(|value| value.parse::<i64>().ok())
                .unwrap_or_else(now_epoch);
            let root = env::var("AIPC_EVIDENCE_ARTIFACT_ROOT")
                .map(PathBuf::from)
                .map_err(|_| "AIPC_EVIDENCE_ARTIFACT_ROOT is required".to_owned())?;
            let verification =
                verify_proof_bundle_with_anchor(&bundle, &trust, anchor_ref, now, &root);
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "ok": verification.valid,
                    "bundleId": bundle.bundle_id,
                    "verification": verification
                }))
                .map_err(|error| error.to_string())?
            );
            if !verification.valid {
                process::exit(1);
            }
        }
        Some("verify-ledger") => {
            let path = required_path(&arguments)?;
            let ledger: EvidenceLedger = read_json(&path)?;
            let verification = ledger.verify();
            let anchor = load_optional_anchor()?;
            let anchor_result = anchor
                .as_ref()
                .map(|(cp, tr)| ledger.verify_against_anchor(cp, tr));
            let anchor_valid = anchor_result.as_ref().map(|res| res.is_ok());
            let anchor_error = anchor_result
                .as_ref()
                .and_then(|res| res.as_ref().err().map(ToString::to_string));
            let ok = verification.valid && anchor_valid.unwrap_or(true);
            println!(
                "{}",
                serde_json::to_string(&json!({
                    "ok": ok,
                    "verification": verification,
                    "anchorValid": anchor_valid,
                    "anchorError": anchor_error
                }))
                .map_err(|error| error.to_string())?
            );
            if !ok {
                process::exit(1);
            }
        }
        _ => {
            return Err(
                "usage: aipc-evidence verify-bundle <bundle.json> | verify-ledger <ledger.json>"
                    .into(),
            );
        }
    }
    Ok(())
}

fn required_path(arguments: &[String]) -> Result<PathBuf, String> {
    arguments
        .get(1)
        .map(PathBuf::from)
        .ok_or_else(|| "verification input path is required".into())
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, String> {
    let bytes = fs::read(path).map_err(|error| format!("{}: {error}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|error| format!("{}: {error}", path.display()))
}

fn load_verifier_trust() -> Result<VerifierTrustStore, String> {
    let path = env::var("AIPC_VERIFIER_TRUST_FILE")
        .map_err(|_| "AIPC_VERIFIER_TRUST_FILE is required".to_owned())?;
    let store: VerifierTrustStore = read_json(Path::new(&path))?;
    store
        .validate_public_only()
        .map_err(|error| error.to_string())?;
    Ok(store)
}

fn load_optional_anchor() -> Result<Option<(LedgerCheckpoint, VerifierTrustStore)>, String> {
    let anchor_env = env::var("AIPC_LEDGER_ANCHOR_FILE")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let trust_env = env::var("AIPC_CHECKPOINT_TRUST_FILE")
        .ok()
        .filter(|v| !v.trim().is_empty());
    match (anchor_env, trust_env) {
        (None, None) => Ok(None),
        (Some(anchor_path), Some(trust_path)) => {
            let checkpoint: LedgerCheckpoint = read_json(Path::new(&anchor_path))?;
            let trust: VerifierTrustStore = read_json(Path::new(&trust_path))?;
            trust
                .validate_public_only()
                .map_err(|error| error.to_string())?;
            Ok(Some((checkpoint, trust)))
        }
        _ => Err(
            "AIPC_LEDGER_ANCHOR_FILE and AIPC_CHECKPOINT_TRUST_FILE must both be set together"
                .into(),
        ),
    }
}

fn now_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or_default()
}
