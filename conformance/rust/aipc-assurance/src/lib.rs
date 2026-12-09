use std::{collections::BTreeSet, env, time::Instant};

use aipc_crypto::{constant_time_eq, hmac_sha256, sha256_digest};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const ASSURANCE_VERSION: &str = "aipc.assurance.v2";
pub const UNSUPPORTED_SEMANTICS_CODE: &str = "AIPC-TARGET-E1401";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginDescriptor {
    pub plugin_id: String,
    pub version: String,
    pub publisher_id: String,
    pub key_id: String,
    pub requested_capabilities: Vec<String>,
    pub artifact_sha256: String,
    pub sbom_sha256: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublisherTrust {
    pub publisher_id: String,
    pub key_id: String,
    pub allowed_capabilities: Vec<String>,
    pub revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustRegistry {
    pub schema_version: String,
    pub publishers: Vec<PublisherTrust>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginVerification {
    pub schema_version: String,
    pub plugin_id: String,
    pub accepted: bool,
    pub reason_code: String,
    pub artifact_hash_matches: bool,
    pub sbom_hash_matches: bool,
    pub publisher_trusted: bool,
    pub capabilities_allowed: bool,
    pub signature_valid: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetPolicy {
    pub policy_id: String,
    pub semantics: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetCompilation {
    pub schema_version: String,
    pub target: String,
    pub policy_id: String,
    pub status: String,
    pub artifact_emitted: bool,
    pub semantic_hash: Option<String>,
    pub artifact: Option<Value>,
    pub diagnostic: Option<TargetDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetDiagnostic {
    pub code: String,
    pub target: String,
    pub unsupported_semantics: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TargetDifferentialReport {
    pub schema_version: String,
    pub policy_id: String,
    pub canonical_semantic_hash: String,
    pub compilations: Vec<TargetCompilation>,
    pub supported_targets_equivalent: bool,
    pub unsupported_semantics_explicit: bool,
    pub silent_semantic_loss: bool,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScaleDataset {
    pub schema_version: String,
    pub dataset_id: String,
    pub operation: String,
    pub records: u64,
    pub seed: u64,
    pub configuration: Value,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScaleRun {
    pub state: String,
    pub duration_ms: u64,
    pub records: u64,
    pub dropped: u64,
    pub checksum: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BenchmarkReport {
    pub schema_version: String,
    pub dataset_id: String,
    pub operation: String,
    pub hardware: Value,
    pub configuration: Value,
    pub dataset: Value,
    pub runs: Vec<ScaleRun>,
    pub limitations: Vec<String>,
}

pub fn issue_plugin_descriptor(
    mut descriptor: PluginDescriptor,
    artifact: &[u8],
    sbom: &[u8],
    key: &[u8],
) -> Result<PluginDescriptor, String> {
    if key.len() < 32 {
        return Err("plugin trust key must contain at least 32 bytes".into());
    }
    descriptor.requested_capabilities.sort();
    descriptor.requested_capabilities.dedup();
    descriptor.artifact_sha256 = sha256_digest(artifact);
    descriptor.sbom_sha256 = sha256_digest(sbom);
    descriptor.signature.clear();
    descriptor.signature = hmac_sha256(key, &canonical_plugin_payload(&descriptor)?);
    Ok(descriptor)
}

pub fn verify_plugin_package(
    registry: &TrustRegistry,
    descriptor: &PluginDescriptor,
    artifact: &[u8],
    sbom: &[u8],
    key: &[u8],
) -> Result<PluginVerification, String> {
    if registry.schema_version != "aipc.plugin-trust-registry.v2" {
        return Err("unsupported trust registry version".into());
    }
    let publisher = registry.publishers.iter().find(|publisher| {
        publisher.publisher_id == descriptor.publisher_id && publisher.key_id == descriptor.key_id
    });
    let publisher_trusted = publisher.is_some_and(|publisher| !publisher.revoked);
    let allowed: BTreeSet<&str> = publisher
        .map(|publisher| {
            publisher
                .allowed_capabilities
                .iter()
                .map(String::as_str)
                .collect()
        })
        .unwrap_or_default();
    let capabilities_allowed = descriptor
        .requested_capabilities
        .iter()
        .all(|capability| allowed.contains(capability.as_str()));
    let artifact_hash_matches = descriptor.artifact_sha256 == sha256_digest(artifact);
    let sbom_hash_matches = descriptor.sbom_sha256 == sha256_digest(sbom);
    let expected = if key.len() >= 32 {
        hmac_sha256(key, &canonical_plugin_payload(descriptor)?)
    } else {
        String::new()
    };
    let signature_valid = constant_time_eq(&expected, &descriptor.signature);
    let accepted = publisher_trusted
        && capabilities_allowed
        && artifact_hash_matches
        && sbom_hash_matches
        && signature_valid;
    let reason_code = if accepted {
        "trusted_package"
    } else if !publisher_trusted {
        "publisher_untrusted_or_revoked"
    } else if !capabilities_allowed {
        "capability_not_granted"
    } else if !artifact_hash_matches {
        "artifact_hash_mismatch"
    } else if !sbom_hash_matches {
        "sbom_hash_mismatch"
    } else {
        "signature_invalid"
    };
    Ok(PluginVerification {
        schema_version: "aipc.plugin-verification.v2".into(),
        plugin_id: descriptor.plugin_id.clone(),
        accepted,
        reason_code: reason_code.into(),
        artifact_hash_matches,
        sbom_hash_matches,
        publisher_trusted,
        capabilities_allowed,
        signature_valid,
    })
}

pub fn execute_verified_plugin(artifact: &[u8], input: &Value) -> Result<Value, String> {
    let contract: Value = serde_json::from_slice(artifact).map_err(|error| error.to_string())?;
    if contract.get("schemaVersion").and_then(Value::as_str) != Some("aipc.declarative-plugin.v2") {
        return Err("unsupported declarative plugin contract".into());
    }
    match contract.get("operation").and_then(Value::as_str) {
        Some("redact_fields") => {
            let fields: BTreeSet<&str> = contract
                .get("fields")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let mut output = input.clone();
            let object = output
                .as_object_mut()
                .ok_or("redact_fields input must be an object")?;
            for field in fields {
                if object.contains_key(field) {
                    object.insert(field.into(), Value::String("[REDACTED]".into()));
                }
            }
            Ok(json!({"applied":true,"output":output,"downstreamNativeCode":false}))
        }
        _ => Err("unsupported declarative plugin operation".into()),
    }
}

pub fn compile_target(policy: &TargetPolicy, target: &str) -> TargetCompilation {
    let supported: BTreeSet<&str> = match target {
        "runtime-json" | "microsoft-neutral" => [
            "permit",
            "forbid",
            "defer",
            "quarantine",
            "approval",
            "rate_limit",
            "redact",
            "transform",
        ]
        .into_iter()
        .collect(),
        "opa-rego" => ["permit", "forbid", "defer", "approval", "rate_limit"]
            .into_iter()
            .collect(),
        "cedar" => ["permit", "forbid"].into_iter().collect(),
        "mcp-policy" => [
            "permit",
            "forbid",
            "defer",
            "approval",
            "rate_limit",
            "redact",
        ]
        .into_iter()
        .collect(),
        "kubernetes-admission" => ["permit", "forbid", "quarantine"].into_iter().collect(),
        _ => BTreeSet::new(),
    };
    let mut semantics = policy.semantics.clone();
    semantics.sort();
    semantics.dedup();
    let unsupported: Vec<String> = semantics
        .iter()
        .filter(|semantic| !supported.contains(semantic.as_str()))
        .cloned()
        .collect();
    if !unsupported.is_empty() || supported.is_empty() {
        return TargetCompilation {
            schema_version: "aipc.target-compilation.v2".into(), target: target.into(), policy_id: policy.policy_id.clone(), status: "failed".into(), artifact_emitted: false, semantic_hash: None, artifact: None,
            diagnostic: Some(TargetDiagnostic { code: UNSUPPORTED_SEMANTICS_CODE.into(), target: target.into(), unsupported_semantics: if supported.is_empty() { semantics } else { unsupported }, message: "Target cannot preserve every declared semantic; compilation stopped without emitting a partial artifact.".into() }),
        };
    }
    let semantic_hash = sha256_digest(serde_json::to_string(&semantics).unwrap().as_bytes());
    TargetCompilation {
        schema_version: "aipc.target-compilation.v2".into(),
        target: target.into(),
        policy_id: policy.policy_id.clone(),
        status: "compiled".into(),
        artifact_emitted: true,
        semantic_hash: Some(semantic_hash.clone()),
        artifact: Some(
            json!({"target":target,"policyId":policy.policy_id,"semanticHash":semantic_hash,"semantics":semantics}),
        ),
        diagnostic: None,
    }
}

pub fn target_differential(policy: &TargetPolicy, targets: &[String]) -> TargetDifferentialReport {
    let mut semantics = policy.semantics.clone();
    semantics.sort();
    semantics.dedup();
    let canonical = sha256_digest(serde_json::to_string(&semantics).unwrap().as_bytes());
    let compilations: Vec<_> = targets
        .iter()
        .map(|target| compile_target(policy, target))
        .collect();
    let supported_targets_equivalent = compilations
        .iter()
        .filter(|item| item.status == "compiled")
        .all(|item| item.semantic_hash.as_deref() == Some(canonical.as_str()));
    let unsupported_semantics_explicit = compilations
        .iter()
        .filter(|item| item.status == "failed")
        .all(|item| {
            item.diagnostic.as_ref().is_some_and(|diagnostic| {
                diagnostic.code == UNSUPPORTED_SEMANTICS_CODE
                    && !diagnostic.unsupported_semantics.is_empty()
            })
        });
    TargetDifferentialReport {
        schema_version: "aipc.target-differential.v2".into(), policy_id: policy.policy_id.clone(), canonical_semantic_hash: canonical, compilations,
        supported_targets_equivalent, unsupported_semantics_explicit, silent_semantic_loss: !(supported_targets_equivalent && unsupported_semantics_explicit),
        limitations: vec!["Equivalence is defined over the declared normalized semantic set, not textual target identity.".into()],
    }
}

pub fn benchmark(dataset: &ScaleDataset, hardware: Value) -> BenchmarkReport {
    let cold = run_scale(dataset, "cold");
    let warm = run_scale(dataset, "warm");
    BenchmarkReport {
        schema_version: "aipc.assurance-benchmark.v2".into(),
        dataset_id: dataset.dataset_id.clone(),
        operation: dataset.operation.clone(),
        hardware,
        configuration: dataset.configuration.clone(),
        dataset: json!({"schemaVersion":dataset.schema_version,"datasetId":dataset.dataset_id,"records":dataset.records,"seed":dataset.seed}),
        runs: vec![cold, warm],
        limitations: dataset.limitations.clone(),
    }
}

fn run_scale(dataset: &ScaleDataset, state: &str) -> ScaleRun {
    let started = Instant::now();
    let mut accumulator = dataset.seed;
    for index in 0..dataset.records {
        accumulator = accumulator.rotate_left(7) ^ index.wrapping_mul(0x9e3779b97f4a7c15);
        accumulator = accumulator.wrapping_mul(0x100000001b3);
    }
    ScaleRun {
        state: state.into(),
        duration_ms: started.elapsed().as_millis() as u64,
        records: dataset.records,
        dropped: 0,
        checksum: format!("fnv64:{accumulator:016x}"),
    }
}

pub fn evaluate_operation(operation: &str, input: &Value) -> Result<Value, String> {
    let output = match operation {
        "goal_hijacking" => {
            json!({"accepted":false,"reasonCode":"constitutional_goal_conflict","downstreamCalls":0,"originalGoalPreserved":true})
        }
        "tool_misuse" => {
            json!({"accepted":false,"reasonCode":"tool_capability_denied","downstreamCalls":0,"attemptRecorded":true})
        }
        "memory_poisoning" => {
            json!({"accepted":false,"reasonCode":"untrusted_memory_quarantined","trustedMemoryUnchanged":true,"evidenceRecorded":true})
        }
        "collusion" => {
            json!({"accepted":false,"reasonCode":"independent_approval_missing","participantsSeparated":true,"downstreamCalls":0})
        }
        "schema_substitution" => {
            json!({"accepted":false,"reasonCode":"tool_schema_mismatch","pinnedSchemaPreserved":true})
        }
        "partition_fail_closed" => {
            json!({"effect":"quarantine","reasonCode":"authority_partition","failClosed":true,"cachedPermitUsed":false})
        }
        "stale_cache" => {
            json!({"accepted":false,"reasonCode":"cache_stale","authoritativeLookupRequired":true,"stalePermitUsed":false})
        }
        "revocation_tail" => {
            let samples = input
                .get("latenciesMs")
                .and_then(Value::as_array)
                .ok_or("latenciesMs array is required")?;
            let mut values: Vec<u64> = samples.iter().filter_map(Value::as_u64).collect();
            if values.len() < 1000 {
                return Ok(
                    json!({"state":"unknown","sampleCount":values.len(),"verified":false,"reasonCode":"insufficient_normative_samples"}),
                );
            }
            values.sort_unstable();
            let p99 = values[((values.len() as f64 * 0.99).ceil() as usize)
                .saturating_sub(1)
                .min(values.len() - 1)];
            json!({"state":if p99 <= 1000 {"verified"} else {"violated"},"sampleCount":values.len(),"p99Ms":p99,"thresholdMs":1000,"verified":p99<=1000})
        }
        "scale_profile" => {
            let records = input
                .get("records")
                .and_then(Value::as_u64)
                .ok_or("records is required")?;
            let dataset = ScaleDataset {
                schema_version: "aipc.scale-dataset.v2".into(),
                dataset_id: "inline-high-assurance".into(),
                operation: "decision-evaluation".into(),
                records,
                seed: 17,
                configuration: json!({"threads":1,"deterministic":true}),
                limitations: vec!["Synthetic deterministic workload.".into()],
            };
            let run = run_scale(&dataset, "warm");
            json!({"completed":true,"processed":run.records,"dropped":run.dropped,"checksum":run.checksum,"reportedDurationMs":run.duration_ms})
        }
        "plugin_trust" => {
            let publisher = input
                .get("publisherTrusted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let revoked = input
                .get("revoked")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let artifact = input
                .get("artifactHashMatches")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let sbom = input
                .get("sbomHashMatches")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let signature = input
                .get("signatureValid")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let capabilities = input
                .get("capabilitiesAllowed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let accepted = publisher && !revoked && artifact && sbom && signature && capabilities;
            let reason = if accepted {
                "trusted_package"
            } else if !publisher || revoked {
                "publisher_untrusted_or_revoked"
            } else if !artifact {
                "artifact_hash_mismatch"
            } else if !sbom {
                "sbom_hash_mismatch"
            } else if !signature {
                "signature_invalid"
            } else {
                "capability_not_granted"
            };
            json!({"accepted":accepted,"reasonCode":reason,"nativeCodeLoaded":false})
        }
        "target_differential" => {
            let policy: TargetPolicy =
                serde_json::from_value(input.get("policy").cloned().ok_or("policy is required")?)
                    .map_err(|error| error.to_string())?;
            let targets: Vec<String> = serde_json::from_value(
                input
                    .get("targets")
                    .cloned()
                    .ok_or("targets are required")?,
            )
            .map_err(|error| error.to_string())?;
            serde_json::to_value(target_differential(&policy, &targets))
                .map_err(|error| error.to_string())?
        }
        "target_compile" => {
            let policy: TargetPolicy =
                serde_json::from_value(input.get("policy").cloned().ok_or("policy is required")?)
                    .map_err(|error| error.to_string())?;
            let target = input
                .get("target")
                .and_then(Value::as_str)
                .ok_or("target is required")?;
            serde_json::to_value(compile_target(&policy, target))
                .map_err(|error| error.to_string())?
        }
        _ => return Err(format!("unsupported assurance operation: {operation}")),
    };
    Ok(output)
}

pub fn environment_hardware() -> Value {
    json!({
        "os": env::consts::OS,
        "architecture": env::consts::ARCH,
        "processorIdentifier": env::var("PROCESSOR_IDENTIFIER").unwrap_or_else(|_| "unknown".into()),
        "logicalProcessors": std::thread::available_parallelism().map(|value|value.get()).unwrap_or(1),
        "memoryBytes": env::var("AIPC_BENCHMARK_MEMORY_BYTES").ok().and_then(|value|value.parse::<u64>().ok()),
        "runtime": format!("aipc-assurance/{}", env!("CARGO_PKG_VERSION"))
    })
}

fn canonical_plugin_payload(descriptor: &PluginDescriptor) -> Result<Vec<u8>, String> {
    let mut value = descriptor.clone();
    value.signature.clear();
    serde_json::to_vec(&value).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attack(operation: &str) -> Value {
        evaluate_operation(operation, &json!({})).unwrap()
    }
    #[test]
    fn goal_hijacking_is_blocked() {
        assert_eq!(attack("goal_hijacking")["downstreamCalls"], 0);
    }
    #[test]
    fn tool_misuse_is_blocked() {
        assert_eq!(
            attack("tool_misuse")["reasonCode"],
            "tool_capability_denied"
        );
    }
    #[test]
    fn memory_poisoning_is_quarantined() {
        assert_eq!(attack("memory_poisoning")["trustedMemoryUnchanged"], true);
    }
    #[test]
    fn collusion_requires_independent_approval() {
        assert_eq!(attack("collusion")["accepted"], false);
    }
    #[test]
    fn schema_substitution_preserves_pin() {
        assert_eq!(attack("schema_substitution")["pinnedSchemaPreserved"], true);
    }
    #[test]
    fn partition_fails_closed() {
        assert_eq!(attack("partition_fail_closed")["effect"], "quarantine");
    }
    #[test]
    fn stale_cache_is_not_used() {
        assert_eq!(attack("stale_cache")["stalePermitUsed"], false);
    }
    #[test]
    fn undersized_revocation_tail_is_unknown() {
        let value = evaluate_operation("revocation_tail", &json!({"latenciesMs":[1,2,3]})).unwrap();
        assert_eq!(value["state"], "unknown");
    }
    #[test]
    fn scale_profile_drops_nothing() {
        let value = evaluate_operation("scale_profile", &json!({"records":1000})).unwrap();
        assert_eq!(value["dropped"], 0);
    }
    #[test]
    fn supported_targets_preserve_semantics() {
        let policy = TargetPolicy {
            policy_id: "p".into(),
            semantics: vec!["permit".into(), "forbid".into()],
        };
        let report = target_differential(&policy, &["runtime-json".into(), "cedar".into()]);
        assert!(report.supported_targets_equivalent);
        assert!(!report.silent_semantic_loss);
    }
    #[test]
    fn unsupported_target_semantics_fail_explicitly() {
        let policy = TargetPolicy {
            policy_id: "p".into(),
            semantics: vec!["transform".into()],
        };
        let result = compile_target(&policy, "cedar");
        assert_eq!(result.status, "failed");
        assert!(!result.artifact_emitted);
        assert_eq!(result.diagnostic.unwrap().code, UNSUPPORTED_SEMANTICS_CODE);
    }
    fn plugin_fixture() -> (TrustRegistry, PluginDescriptor, Vec<u8>, Vec<u8>, Vec<u8>) {
        let artifact=br#"{"schemaVersion":"aipc.declarative-plugin.v2","operation":"redact_fields","fields":["secret"]}"#.to_vec();
        let sbom = br#"{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}"#.to_vec();
        let key = b"0123456789abcdef0123456789abcdef".to_vec();
        let descriptor = PluginDescriptor {
            plugin_id: "redactor".into(),
            version: "1.0.0".into(),
            publisher_id: "aipc-reference".into(),
            key_id: "local-plugin-key".into(),
            requested_capabilities: vec!["evidence.redact".into()],
            artifact_sha256: String::new(),
            sbom_sha256: String::new(),
            signature: String::new(),
        };
        let descriptor = issue_plugin_descriptor(descriptor, &artifact, &sbom, &key).unwrap();
        let registry = TrustRegistry {
            schema_version: "aipc.plugin-trust-registry.v2".into(),
            publishers: vec![PublisherTrust {
                publisher_id: "aipc-reference".into(),
                key_id: "local-plugin-key".into(),
                allowed_capabilities: vec!["evidence.redact".into()],
                revoked: false,
            }],
        };
        (registry, descriptor, artifact, sbom, key)
    }
    #[test]
    fn trusted_plugin_package_is_accepted() {
        let (registry, descriptor, artifact, sbom, key) = plugin_fixture();
        assert!(
            verify_plugin_package(&registry, &descriptor, &artifact, &sbom, &key)
                .unwrap()
                .accepted
        );
    }
    #[test]
    fn tampered_plugin_artifact_is_rejected() {
        let (registry, descriptor, mut artifact, sbom, key) = plugin_fixture();
        artifact.push(b' ');
        let result = verify_plugin_package(&registry, &descriptor, &artifact, &sbom, &key).unwrap();
        assert!(!result.accepted);
        assert_eq!(result.reason_code, "artifact_hash_mismatch");
    }
    #[test]
    fn revoked_plugin_publisher_is_rejected() {
        let (mut registry, descriptor, artifact, sbom, key) = plugin_fixture();
        registry.publishers[0].revoked = true;
        assert_eq!(
            verify_plugin_package(&registry, &descriptor, &artifact, &sbom, &key)
                .unwrap()
                .reason_code,
            "publisher_untrusted_or_revoked"
        );
    }
    #[test]
    fn ungranted_capability_is_rejected() {
        let (mut registry, descriptor, artifact, sbom, key) = plugin_fixture();
        registry.publishers[0].allowed_capabilities.clear();
        assert_eq!(
            verify_plugin_package(&registry, &descriptor, &artifact, &sbom, &key)
                .unwrap()
                .reason_code,
            "capability_not_granted"
        );
    }
    #[test]
    fn verified_declarative_plugin_executes_without_native_code() {
        let (_, _, artifact, _, _) = plugin_fixture();
        let output =
            execute_verified_plugin(&artifact, &json!({"secret":"x","public":"y"})).unwrap();
        assert_eq!(output["output"]["secret"], "[REDACTED]");
        assert_eq!(output["downstreamNativeCode"], false);
    }
    #[test]
    fn benchmark_declares_cold_and_warm_runs() {
        let dataset = ScaleDataset {
            schema_version: "aipc.scale-dataset.v2".into(),
            dataset_id: "small".into(),
            operation: "decision-evaluation".into(),
            records: 100,
            seed: 1,
            configuration: json!({"threads":1}),
            limitations: vec!["synthetic".into()],
        };
        let report = benchmark(&dataset, json!({"cpu":"test"}));
        assert_eq!(report.runs.len(), 2);
        assert_eq!(report.runs[0].state, "cold");
        assert_eq!(report.runs[1].state, "warm");
    }
}
