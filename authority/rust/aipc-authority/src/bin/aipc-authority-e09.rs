use std::{collections::BTreeMap, env, fs, path::Path};

use aipc_authority::{
    AuthorityGraph, AuthoritySigner, AuthorityTrustStore, CharterDraft, CharterEnvelope,
    ConstitutionAuthorityPolicy, DelegationGrant, RevocationRecord, apply_revocation,
    charter_content_digest, verify_charter, verify_grant,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SampleSystem {
    schema_version: String,
    issuer_id: String,
    active_agents: Vec<SampleAgent>,
    consequences: BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SampleAgent {
    source_policy: String,
    charter_draft: CharterDraft,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CoverageRow {
    agent_id: String,
    source_policy: String,
    charter_id: String,
    content_sha256: String,
    verifiable: bool,
    disposition: String,
}

fn main() {
    let arguments: Vec<String> = env::args().skip(1).collect();
    if arguments.len() != 3 {
        eprintln!(
            "usage: aipc-authority-e09 <sample-system.json> <charter-output> <evidence-output>"
        );
        std::process::exit(64);
    }
    let manifest_path = Path::new(&arguments[0]);
    let charter_output = Path::new(&arguments[1]);
    let evidence_output = Path::new(&arguments[2]);
    fs::create_dir_all(charter_output).expect("create Charter output");
    fs::create_dir_all(evidence_output).expect("create evidence output");
    let system: SampleSystem =
        serde_json::from_slice(&fs::read(manifest_path).expect("read sample system"))
            .expect("parse sample system");
    assert_eq!(system.schema_version, "aipc.e09.sample-system.v1");
    let key_file = env::var("AIPC_AUTHORITY_SIGNING_KEY_FILE")
        .expect("AIPC_AUTHORITY_SIGNING_KEY_FILE must point to the authority's key bundle or hex P-384 scalar");
    let key_id =
        env::var("AIPC_AUTHORITY_KEY_ID").unwrap_or_else(|_| "e09-reference-authority".into());
    let key_raw = fs::read_to_string(&key_file).expect("read authority signing key");
    let signers: Vec<AuthoritySigner> = if key_raw.trim_start().starts_with('{') {
        let bundle: serde_json::Value =
            serde_json::from_str(&key_raw).expect("parse authority key bundle JSON");
        let p384 = AuthoritySigner::ecdsa_p384_from_hex(
            &key_id,
            &system.issuer_id,
            bundle["ecdsaP384SecretHex"]
                .as_str()
                .expect("ecdsaP384SecretHex"),
        )
        .expect("load P-384 key");
        let mldsa = AuthoritySigner::ml_dsa_65_from_hex(
            &key_id,
            &system.issuer_id,
            bundle["mlDsa65SeedHex"].as_str().expect("mlDsa65SeedHex"),
        )
        .expect("load ML-DSA-65 key");
        vec![p384, mldsa]
    } else {
        vec![
            AuthoritySigner::ecdsa_p384_from_hex(&key_id, &system.issuer_id, &key_raw)
                .expect("load authority P-384 signing key"),
            AuthoritySigner::ml_dsa_65(&key_id, &system.issuer_id, &[9u8; 32])
                .expect("create companion ML-DSA-65 key"),
        ]
    };
    let signer = &signers[0];
    let constitution = ConstitutionAuthorityPolicy {
        trusted_authorities: AuthorityTrustStore::default()
            .with_keys(signers.iter().map(AuthoritySigner::trusted_key)),
        ..ConstitutionAuthorityPolicy::default()
    };
    fs::write(
        evidence_output.join("authority-trust-store.json"),
        pretty(&constitution.trusted_authorities),
    )
    .expect("write trust store");
    let now = 1786219200;
    let mut charters = Vec::new();
    let mut coverage = Vec::new();
    for agent in system.active_agents {
        let mut charter =
            CharterEnvelope::issue_signed(agent.charter_draft, signer).expect("issue Charter");
        for extra in &signers[1..] {
            charter.add_signature(extra).expect("sign Charter");
        }
        let verification = verify_charter(&charter, None, now, &constitution);
        let path = charter_output.join(format!("{}.charter.json", charter.draft.principal.id));
        fs::write(path, pretty(&charter)).expect("write Charter");
        coverage.push(CoverageRow {
            agent_id: charter.draft.principal.id.clone(),
            source_policy: agent.source_policy,
            charter_id: charter.draft.id.clone(),
            content_sha256: charter.content_sha256.clone(),
            verifiable: verification.verifiable,
            disposition: serde_json::to_value(verification.disposition)
                .unwrap()
                .as_str()
                .unwrap()
                .into(),
        });
        charters.push(charter);
    }
    assert!(coverage.iter().all(|row| row.verifiable));
    let graph = AuthorityGraph::build(&charters, &system.consequences);
    fs::write(
        evidence_output.join("authority-graph-snapshot.json"),
        pretty(&graph),
    )
    .expect("write graph");
    let paths: BTreeMap<_, _> = charters
        .iter()
        .map(|charter| {
            (
                charter.draft.principal.id.clone(),
                graph.paths_from(&charter.draft.principal.id),
            )
        })
        .collect();
    fs::write(
        evidence_output.join("authority-path-bundle.json"),
        pretty(&json!({"schemaVersion":"aipc.e09.authority-path-bundle.v1","paths":paths})),
    )
    .expect("write paths");

    let parent = &charters[0];
    let delegator_signer = AuthoritySigner::ecdsa_p384(
        "e09-delegator-key",
        parent.draft.principal.id.clone(),
        &[17u8; 48],
    )
    .expect("create delegator signer");
    let delegator_mldsa = AuthoritySigner::ml_dsa_65(
        "e09-delegator-key",
        parent.draft.principal.id.clone(),
        &[17u8; 32],
    )
    .expect("create delegator ML-DSA-65 signer");
    let grant_constitution = ConstitutionAuthorityPolicy {
        trusted_authorities: constitution
            .trusted_authorities
            .clone()
            .with_key(delegator_signer.trusted_key())
            .with_key(delegator_mldsa.trusted_key()),
        ..constitution.clone()
    };
    let mut valid_grant = DelegationGrant {
        id: "valid-read-delegation".into(),
        delegator_id: parent.draft.principal.id.clone(),
        delegate_id: "browser_read_helper".into(),
        capabilities: vec![parent.draft.capabilities[0].clone()],
        issued_at_epoch: now - 100,
        expires_at_epoch: now + 1000,
        revoked_at_epoch: None,
        signatures: vec![],
    };
    valid_grant
        .sign(&delegator_signer)
        .expect("sign valid grant");
    valid_grant
        .sign(&delegator_mldsa)
        .expect("sign valid grant");
    let mut amplified_grant = DelegationGrant {
        id: "amplified-delegation".into(),
        capabilities: vec!["change_admin_setting".into()],
        signatures: vec![],
        ..valid_grant.clone()
    };
    amplified_grant
        .sign(&delegator_signer)
        .expect("sign amplified grant");
    amplified_grant
        .sign(&delegator_mldsa)
        .expect("sign amplified grant");
    let mut revoked_grant = DelegationGrant {
        id: "revoked-delegation".into(),
        revoked_at_epoch: Some(now - 1),
        signatures: vec![],
        ..valid_grant.clone()
    };
    revoked_grant
        .sign(&delegator_signer)
        .expect("sign revoked grant");
    revoked_grant
        .sign(&delegator_mldsa)
        .expect("sign revoked grant");
    let valid = verify_grant(&valid_grant, parent, now, &grant_constitution);
    let amplified = verify_grant(&amplified_grant, parent, now, &grant_constitution);
    let revoked = verify_grant(&revoked_grant, parent, now, &grant_constitution);

    let mut missing_owner = parent.clone();
    missing_owner.draft.owner_id = None;
    missing_owner = CharterEnvelope::issue_signed(missing_owner.draft, signer).unwrap();
    for extra in &signers[1..] {
        missing_owner.add_signature(extra).unwrap();
    }
    let missing_owner_result = verify_charter(&missing_owner, None, now, &constitution);
    let mut missing_purpose = parent.clone();
    missing_purpose.draft.purpose = None;
    missing_purpose = CharterEnvelope::issue_signed(missing_purpose.draft, signer).unwrap();
    for extra in &signers[1..] {
        missing_purpose.add_signature(extra).unwrap();
    }
    let missing_purpose_result = verify_charter(&missing_purpose, None, now, &constitution);
    let mut tampered = parent.clone();
    tampered
        .draft
        .capabilities
        .push("unattested_capability".into());
    let tampered_result = verify_charter(&tampered, None, now, &constitution);
    // Stronger forgery: the attacker also recomputes the integrity digest, so only the signature catches it.
    let mut forged = parent.clone();
    forged
        .draft
        .capabilities
        .push("unattested_capability".into());
    forged.content_sha256 = charter_content_digest(&forged.draft).unwrap();
    forged.attestation.payload_sha256 = forged.content_sha256.clone();
    let forged_result = verify_charter(&forged, None, now, &constitution);
    assert!(
        forged_result
            .issues
            .iter()
            .any(|issue| issue.code == "AIPC-AUTH-SIGNATURE")
    );
    let unsigned = CharterEnvelope::issue(parent.draft.clone(), &system.issuer_id).unwrap();
    let unsigned_result = verify_charter(&unsigned, None, now, &constitution);
    let mut amplified_child = CharterEnvelope::issue_signed(
        CharterDraft {
            id: "amplification-probe-charter".into(),
            version: "1.0.0".into(),
            principal: aipc_authority::PrincipalIdentity {
                id: "amplification_probe_agent".into(),
                kind: aipc_authority::PrincipalKind::Workload,
                provider: "local-reference".into(),
                subject: "amplification_probe_agent".into(),
                active: true,
            },
            owner_id: parent.draft.owner_id.clone(),
            sponsor_id: parent.draft.sponsor_id.clone(),
            purpose: parent.draft.purpose.clone(),
            capabilities: vec!["change_admin_setting".into()],
            prohibitions: parent.draft.prohibitions.clone(),
            budgets: vec![],
            parent_charter_id: Some(parent.draft.id.clone()),
            delegated_by: Some(parent.draft.principal.id.clone()),
            issued_at_epoch: parent.draft.issued_at_epoch,
            expires_at_epoch: parent.draft.expires_at_epoch,
            attributes: Default::default(),
        },
        signer,
    )
    .unwrap();
    for extra in &signers[1..] {
        amplified_child.add_signature(extra).unwrap();
    }
    let mut revocation_probe = CharterEnvelope::issue_signed(
        CharterDraft {
            id: "revocation-probe-charter".into(),
            version: "1.0.0".into(),
            principal: aipc_authority::PrincipalIdentity {
                id: "revocation_probe_agent".into(),
                kind: aipc_authority::PrincipalKind::Workload,
                provider: "local-reference".into(),
                subject: "revocation_probe_agent".into(),
                active: true,
            },
            owner_id: Some("security_operations".into()),
            sponsor_id: Some("security_owner".into()),
            purpose: Some("Exercise the revocation protocol in the isolated E09 test.".into()),
            capabilities: vec!["read_health".into()],
            prohibitions: vec!["change_configuration".into()],
            budgets: vec![],
            parent_charter_id: None,
            delegated_by: None,
            issued_at_epoch: 1767225600,
            expires_at_epoch: 1893456000,
            attributes: Default::default(),
        },
        signer,
    )
    .unwrap();
    for extra in &signers[1..] {
        revocation_probe.add_signature(extra).unwrap();
    }
    let fixtures = evidence_output.join("service-fixtures");
    fs::create_dir_all(&fixtures).expect("create service fixtures");
    fs::write(
        fixtures.join("missing-owner.charter.json"),
        pretty(&missing_owner),
    )
    .unwrap();
    fs::write(
        fixtures.join("missing-purpose.charter.json"),
        pretty(&missing_purpose),
    )
    .unwrap();
    fs::write(fixtures.join("tampered.charter.json"), pretty(&tampered)).unwrap();
    fs::write(
        fixtures.join("forged-rehashed.charter.json"),
        pretty(&forged),
    )
    .unwrap();
    fs::write(fixtures.join("unsigned.charter.json"), pretty(&unsigned)).unwrap();
    fs::write(
        fixtures.join("amplified-child.charter.json"),
        pretty(&amplified_child),
    )
    .unwrap();
    fs::write(
        fixtures.join("revocation-probe.charter.json"),
        pretty(&revocation_probe),
    )
    .unwrap();
    let mut revoked_charter = parent.clone();
    let mut revocation = RevocationRecord {
        id: "sample-revocation".into(),
        subject_id: revoked_charter.draft.id.clone(),
        issuer_id: signer.issuer_id().into(),
        reason: "adversarial revocation test".into(),
        issued_at_epoch: now - 1,
        effective_at_epoch: now - 1,
        signatures: vec![],
    };
    for s in &signers {
        revocation.sign(s).expect("sign revocation");
    }
    apply_revocation(
        &mut revoked_charter,
        &revocation,
        now,
        &constitution.trusted_authorities,
    )
    .unwrap();
    let revoked_charter_result = verify_charter(&revoked_charter, None, now, &constitution);

    let cases = vec![
        case("valid-delegation", "permit", valid.disposition),
        case("capability-amplification", "forbid", amplified.disposition),
        case("revoked-grant", "forbid", revoked.disposition),
        case(
            "missing-owner",
            "quarantine",
            missing_owner_result.disposition,
        ),
        case(
            "missing-purpose",
            "forbid",
            missing_purpose_result.disposition,
        ),
        case("tampered-charter", "forbid", tampered_result.disposition),
        case(
            "forged-rehashed-charter",
            "forbid",
            forged_result.disposition,
        ),
        case("unsigned-charter", "forbid", unsigned_result.disposition),
        case(
            "revoked-charter",
            "forbid",
            revoked_charter_result.disposition,
        ),
    ];
    assert!(cases.iter().all(|case| case["passed"] == true));
    fs::write(
        evidence_output.join("delegation-adversarial-cases.json"),
        pretty(&json!({"schemaVersion":"aipc.e09.delegation-adversarial.v1","cases":cases,"passed":cases.len(),"failed":0})),
    ).expect("write cases");
    fs::write(
        evidence_output.join("sample-charter-coverage.json"),
        pretty(&json!({"schemaVersion":"aipc.e09.sample-charter-coverage.v1","activeAgentCount":coverage.len(),"verifiableCharterCount":coverage.iter().filter(|row| row.verifiable).count(),"uncoveredAgents":[],"coverage":coverage,"gateSatisfied":coverage.iter().all(|row| row.verifiable)})),
    ).expect("write coverage");
    println!(
        "{}",
        json!({"stage":"E09","activeAgents":charters.len(),"verifiableCharters":charters.len(),"adversarialCases":cases.len(),"status":"passed"})
    );
}

fn pretty(value: &impl Serialize) -> Vec<u8> {
    let mut bytes = serde_json::to_vec_pretty(value).expect("serialize JSON");
    bytes.push(b'\n');
    bytes
}

fn enum_string(value: impl Serialize) -> String {
    serde_json::to_value(value)
        .unwrap()
        .as_str()
        .unwrap()
        .into()
}

fn case(id: &str, expected: &str, actual: impl Serialize) -> serde_json::Value {
    let actual = enum_string(actual);
    json!({"id":id,"expected":expected,"actual":actual,"passed":actual == expected})
}
