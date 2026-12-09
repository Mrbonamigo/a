//! Integration tests against a real PostgreSQL. Skipped unless `AIPC_TEST_PG_PORT` is set.
//!
//! Expected setup (CI does this): a server on 127.0.0.1:$AIPC_TEST_PG_PORT with an admin
//! role (`AIPC_TEST_PG_ADMIN_USER`/`AIPC_TEST_PG_ADMIN_PASSWORD`), an empty database
//! `AIPC_TEST_PG_DB` and a login role `aipc_node` with password `AIPC_TEST_PG_NODE_PASSWORD`.

use std::path::PathBuf;

use aipc_authority::{
    AuthoritySigner, AuthorityTrustStore, CharterDraft, CharterEnvelope,
    ConstitutionAuthorityPolicy, PrincipalIdentity, PrincipalKind,
};
use aipc_decision::{
    BudgetCheck, DecisionEngine, DecisionPolicy, DecisionRequest, DecisionRule, RuleOutcome,
    compute_request_fingerprint,
};
use aipc_node_core::{DbTlsMode, NodeConfig, NodeError, PostgresStore};
use aipc_protocol::{COMPILE_PROTOCOL_VERSION, CompileRequest};

fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}

fn signers() -> (AuthoritySigner, AuthoritySigner) {
    (
        AuthoritySigner::ecdsa_p384("it-key", "issuer", &[7u8; 48]).unwrap(),
        AuthoritySigner::ml_dsa_65("it-key", "issuer", &[7u8; 32]).unwrap(),
    )
}

fn store() -> Option<PostgresStore> {
    let config = config()?;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let store = PostgresStore::new(config).unwrap();
    // Tests run in parallel; migrations on a fresh database must not race each other.
    static MIGRATE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _serialized = MIGRATE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let report = store
        .migrate(&root.join("database/postgresql/migrations"))
        .unwrap();
    assert!(report.gate_satisfied, "{report:?}");
    Some(store)
}

fn config() -> Option<NodeConfig> {
    let port: u16 = std::env::var("AIPC_TEST_PG_PORT").ok()?.parse().ok()?;
    let (a, b) = signers();
    let artifacts = std::env::temp_dir().join(format!("aipc-it-{}", std::process::id()));
    let config = NodeConfig {
        db_host: "127.0.0.1".into(),
        db_port: port,
        db_name: env("AIPC_TEST_PG_DB", "aipc"),
        db_user: "aipc_node".into(),
        db_password: env("AIPC_TEST_PG_NODE_PASSWORD", "nodepw"),
        db_admin_user: Some(env("AIPC_TEST_PG_ADMIN_USER", "pgadmin")),
        db_admin_password: Some(env("AIPC_TEST_PG_ADMIN_PASSWORD", "adminpw")),
        db_tls: DbTlsMode::Disable,
        db_root_cert: None,
        db_pool_size: 4,
        pg_bin: None,
        artifact_root: artifacts,
        bind: "127.0.0.1:0".into(),
        constitution: ConstitutionAuthorityPolicy {
            trusted_authorities: AuthorityTrustStore::default()
                .with_key(a.trusted_key())
                .with_key(b.trusted_key()),
            ..ConstitutionAuthorityPolicy::default()
        },
        verifier_trust: Default::default(),
        ledger_anchor: None,
    };
    Some(config)
}

fn charter(id: &str, now: i64) -> CharterEnvelope {
    let (a, b) = signers();
    let mut c = CharterEnvelope::issue_signed(
        CharterDraft {
            id: id.into(),
            version: "1".into(),
            principal: PrincipalIdentity {
                id: format!("agent-{id}"),
                kind: PrincipalKind::Workload,
                provider: "local".into(),
                subject: format!("agent-{id}"),
                active: true,
            },
            owner_id: Some("owner".into()),
            sponsor_id: Some("sponsor".into()),
            purpose: Some("integration test".into()),
            capabilities: vec!["read".into()],
            prohibitions: vec!["delete".into()],
            budgets: vec![],
            parent_charter_id: None,
            delegated_by: None,
            issued_at_epoch: now - 10,
            expires_at_epoch: now + 3600,
            attributes: Default::default(),
        },
        &a,
    )
    .unwrap();
    c.add_signature(&b).unwrap();
    c
}

fn unique(prefix: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}-{nanos}")
}

#[test]
fn store_round_trips_on_real_postgres() {
    let Some(store) = store() else {
        eprintln!("skipped: AIPC_TEST_PG_PORT not set");
        return;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    // Migrations are idempotent.
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let again = store
        .migrate(&root.join("database/postgresql/migrations"))
        .unwrap();
    assert!(
        again.applied.is_empty() && again.gate_satisfied,
        "{again:?}"
    );

    let health = store.health().unwrap();
    assert_eq!(health.status, "ready");

    // Compilation persistence is content addressed and idempotent.
    let source = format!(
        "aipl 3;\nmodule it;\npolicy {} {{ permit \"read\" when context.ok == true; }}\n",
        unique("p").replace('-', "_")
    );
    let request = CompileRequest {
        schema_version: COMPILE_PROTOCOL_VERSION.into(),
        request_id: unique("req"),
        locale: "en-US".into(),
        source_name: "it.aipl".into(),
        source: source.clone(),
    };
    let result = aipl_compiler::compile(&request);
    assert!(result.ok, "{result:?}");
    let persisted = store.persist_compilation(&request, &result).unwrap();
    let again = store.persist_compilation(&request, &result).unwrap();
    assert_eq!(persisted.database_id, again.database_id);
    let stored = store
        .fetch_policy_compile_result(&result.source_fingerprint)
        .unwrap()
        .unwrap();
    assert!(stored.contains(&result.source_fingerprint));

    // Decision policies round trip with integrity hashes, including text that would have
    // broken the v2 pipe-delimited psql output.
    let policy = DecisionPolicy {
        data_classes: Vec::new(),
        id: unique("policy"),
        semantic_hash: format!("sha256:{}", "c".repeat(64)),
        rules: vec![DecisionRule {
            id: "r|with|pipes\nand newline".into(),
            action: "read".into(),
            resource: "*".into(),
            outcome: RuleOutcome::Permit {
                obligations: vec![],
            },
            condition: None,
            layer: Default::default(),
        }],
    };
    store.register_decision_policy(&policy, None, "it").unwrap();
    assert_eq!(
        store.fetch_decision_policy(&policy.id).unwrap(),
        Some(policy.clone())
    );
    assert_eq!(store.fetch_decision_policy("missing-policy").unwrap(), None);

    // Charters.
    let c = charter(&unique("charter"), now);
    let verification = store.register_charter(&c, now).unwrap();
    assert!(verification.verifiable, "{verification:?}");
    assert_eq!(store.fetch_charter(&c.draft.id).unwrap(), Some(c.clone()));

    // Budgets are consumed atomically and refuse past the limit.
    let check = BudgetCheck {
        charter_id: c.draft.id.clone(),
        budget_id: "calls".into(),
        window_bucket: 1,
        limit: 2,
        window_seconds: 60,
        increment: 1,
    };
    assert_eq!(
        store.check_and_consume_budgets(&[check.clone()]).unwrap(),
        None
    );
    assert_eq!(
        store.check_and_consume_budgets(&[check.clone()]).unwrap(),
        None
    );
    assert_eq!(
        store.check_and_consume_budgets(&[check.clone()]).unwrap(),
        Some((2, 60))
    );

    // Decisions: persist, idempotent replay, nonce replay and idempotency conflict.
    let engine = DecisionEngine::new("node", [9u8; 32])
        .unwrap()
        .with_constitution(store.config().constitution.clone());
    let decision_request = DecisionRequest {
        request_id: unique("dr"),
        principal_id: c.draft.principal.id.clone(),
        charter_id: c.draft.id.clone(),
        action: "read".into(),
        resource: "record".into(),
        payload: serde_json::json!({"k": "v"}),
        tool_schema_hash: format!("sha256:{}", "a".repeat(64)),
        nonce: unique("nonce"),
        idempotency_key: unique("idem"),
        requested_at_epoch: now,
        context: serde_json::Value::Null,
        resource_attributes: serde_json::Value::Null,
    };
    let (envelope, proof) = engine.decide(&decision_request, &c, &policy, now).unwrap();
    let fingerprint = compute_request_fingerprint(&decision_request, &policy).unwrap();
    store
        .persist_decision(&envelope, &proof, &fingerprint)
        .unwrap();
    store
        .persist_decision(&envelope, &proof, &fingerprint)
        .unwrap();
    assert_eq!(
        store.fetch_decision(&envelope.decision_id).unwrap(),
        Some(envelope.clone())
    );
    assert_eq!(
        store
            .fetch_decision_correctness(&envelope.decision_id)
            .unwrap(),
        Some(proof.clone())
    );
    let (by_key, fp) = store
        .decision_by_idempotency_key(&envelope.idempotency_key)
        .unwrap()
        .unwrap();
    assert_eq!(by_key, envelope);
    assert_eq!(fp.as_deref(), Some(fingerprint.as_str()));

    let mut replayed_nonce = envelope.clone();
    replayed_nonce.decision_id = unique("other");
    replayed_nonce.idempotency_key = unique("idem2");
    assert!(matches!(
        store.persist_decision(&replayed_nonce, &proof, &fingerprint),
        Err(NodeError::Contract(_))
    ));
    let mut conflicting = envelope.clone();
    conflicting.decision_id = unique("conflict");
    conflicting.nonce = unique("nonce2");
    assert!(matches!(
        store.persist_decision(&conflicting, &proof, &fingerprint),
        Err(NodeError::Conflict(_))
    ));

    // Sessions and roles.
    let token = unique("token");
    store
        .create_session_with_roles("alice", "Alice", &token, now + 600, &["operator".into()])
        .unwrap();
    let session = store.validate_session(&token).unwrap().unwrap();
    assert_eq!(session.principal_id, "alice");
    assert!(session.has_role("operator"));
    assert!(store.validate_session("wrong-token").unwrap().is_none());

    // Jobs.
    let job = unique("job");
    store.enqueue_job(&job, "noop", "{}").unwrap();
    let mut completed = Vec::new();
    while let Some(id) = store.run_next_job().unwrap() {
        completed.push(id);
    }
    assert!(completed.contains(&job));

    // The store survives a failed statement (the transaction is rolled back, the
    // connection is reusable).
    assert!(
        store
            .persist_decision(&conflicting, &proof, &fingerprint)
            .is_err()
    );
    assert_eq!(store.health().unwrap().status, "ready");
}

/// Concurrent writers share the bounded pool; a race on one idempotency key yields
/// exactly one stored decision, every same-request writer succeeds, and writers that
/// reuse the key for a different request or reuse the nonce are refused.
#[test]
fn concurrent_decisions_resolve_races_through_constraints() {
    let Some(store) = store() else {
        eprintln!("skipping: AIPC_TEST_PG_PORT not set");
        return;
    };
    let store = std::sync::Arc::new(store);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let c = charter(&unique("charter"), now);
    store.register_charter(&c, now).unwrap();
    let policy = DecisionPolicy {
        data_classes: Vec::new(),
        id: unique("policy"),
        semantic_hash: format!("sha256:{}", "b".repeat(64)),
        rules: vec![DecisionRule {
            id: "allow-read".into(),
            action: "read".into(),
            resource: "*".into(),
            outcome: RuleOutcome::Permit {
                obligations: vec![],
            },
            condition: None,
            layer: Default::default(),
        }],
    };
    let engine = DecisionEngine::new("node", [9u8; 32])
        .unwrap()
        .with_constitution(store.config().constitution.clone());
    let base = DecisionRequest {
        request_id: unique("race"),
        principal_id: c.draft.principal.id.clone(),
        charter_id: c.draft.id.clone(),
        action: "read".into(),
        resource: "record".into(),
        payload: serde_json::json!({"k": "v"}),
        tool_schema_hash: format!("sha256:{}", "a".repeat(64)),
        nonce: unique("race-nonce"),
        idempotency_key: unique("race-idem"),
        requested_at_epoch: now,
        context: serde_json::Value::Null,
        resource_attributes: serde_json::Value::Null,
    };
    let (winner, proof) = engine.decide(&base, &c, &policy, now).unwrap();
    let fingerprint = compute_request_fingerprint(&base, &policy).unwrap();

    // Race 1: one idempotency key, half the writers send the same decision, half send
    // a different one. Exactly one decision is stored, and a writer succeeds iff its
    // decision is the stored one.
    let mut handles = Vec::new();
    for worker in 0..16 {
        let store = std::sync::Arc::clone(&store);
        let mut envelope = winner.clone();
        if worker % 2 == 1 {
            envelope.decision_id = format!("{}-{worker}", envelope.decision_id);
            envelope.nonce = format!("{}-{worker}", envelope.nonce);
        }
        let proof = proof.clone();
        let fingerprint = fingerprint.clone();
        handles.push(std::thread::spawn(move || {
            let result = store.persist_decision(&envelope, &proof, &fingerprint);
            (envelope, result)
        }));
    }
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let (stored, _) = store
        .decision_by_idempotency_key(&winner.idempotency_key)
        .unwrap()
        .expect("one decision stored");
    for (envelope, result) in &results {
        if envelope.decision_id == stored.decision_id {
            assert!(result.is_ok(), "stored request refused: {result:?}");
        } else {
            assert!(matches!(result, Err(NodeError::Conflict(_))), "{result:?}");
        }
    }

    // Race 2: one nonce, distinct idempotency keys. Exactly one writer wins; the
    // others are refused as replays.
    let nonce = unique("race2-nonce");
    let mut handles = Vec::new();
    for worker in 0..12 {
        let store = std::sync::Arc::clone(&store);
        let mut envelope = winner.clone();
        envelope.decision_id = format!("{}-n{worker}", winner.decision_id);
        envelope.idempotency_key = format!("{}-n{worker}", winner.idempotency_key);
        envelope.nonce = nonce.clone();
        let proof = proof.clone();
        let fingerprint = fingerprint.clone();
        handles.push(std::thread::spawn(move || {
            store.persist_decision(&envelope, &proof, &fingerprint)
        }));
    }
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(
        results.iter().filter(|r| r.is_ok()).count(),
        1,
        "{results:?}"
    );
    assert!(
        results
            .iter()
            .all(|r| r.is_ok() || matches!(r, Err(NodeError::Contract(_)))),
        "{results:?}"
    );
    assert_eq!(
        store.fetch_decision(&stored.decision_id).unwrap(),
        Some(stored.clone())
    );
    assert_eq!(store.health().unwrap().status, "ready");
}

/// Verified TLS to the database: the node connects with `verify-full` when given the
/// test CA, and refuses the same server when it has to rely on public WebPKI roots.
/// Runs when `AIPC_TEST_PG_TLS_ROOTCERT` names the CA of a TLS-enabled test server.
#[test]
fn verified_tls_connects_and_rejects_untrusted_servers() {
    let Some(root_cert) = std::env::var_os("AIPC_TEST_PG_TLS_ROOTCERT") else {
        eprintln!("skipping: AIPC_TEST_PG_TLS_ROOTCERT not set");
        return;
    };
    // Ensure the schema exists so `health` has something to count.
    let Some(_) = store() else { return };
    let mut trusted = config().unwrap();
    trusted.db_host = "localhost".into();
    trusted.db_tls = DbTlsMode::VerifyFull;
    trusted.db_root_cert = Some(root_cert.into());
    let store = PostgresStore::new(trusted.clone()).unwrap();
    assert_eq!(store.health().unwrap().status, "ready");

    let mut untrusted = trusted;
    untrusted.db_root_cert = None;
    let error = PostgresStore::new(untrusted).unwrap().health().unwrap_err();
    assert!(
        error.to_string().to_lowercase().contains("certificate"),
        "{error}"
    );
}

/// Budget debit and decision write are one transaction: a decision that cannot be stored
/// costs nothing, a replay is not charged twice, and concurrent decisions never exceed
/// the limit.
#[test]
fn budgets_are_debited_atomically_with_the_decision() {
    let Some(store) = store() else {
        eprintln!("skipping: AIPC_TEST_PG_PORT not set");
        return;
    };
    let store = std::sync::Arc::new(store);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let c = charter(&unique("charter"), now);
    store.register_charter(&c, now).unwrap();
    let policy = DecisionPolicy {
        data_classes: Vec::new(),
        id: unique("policy"),
        semantic_hash: format!("sha256:{}", "b".repeat(64)),
        rules: vec![DecisionRule {
            id: "allow-read".into(),
            action: "read".into(),
            resource: "*".into(),
            outcome: RuleOutcome::Permit {
                obligations: vec![],
            },
            condition: None,
            layer: Default::default(),
        }],
    };
    let engine = DecisionEngine::new("node", [9u8; 32])
        .unwrap()
        .with_constitution(store.config().constitution.clone());
    let base = DecisionRequest {
        request_id: unique("race"),
        principal_id: c.draft.principal.id.clone(),
        charter_id: c.draft.id.clone(),
        action: "read".into(),
        resource: "record".into(),
        payload: serde_json::json!({"k": "v"}),
        tool_schema_hash: format!("sha256:{}", "a".repeat(64)),
        nonce: unique("race-nonce"),
        idempotency_key: unique("race-idem"),
        requested_at_epoch: now,
        context: serde_json::Value::Null,
        resource_attributes: serde_json::Value::Null,
    };
    let (winner, proof) = engine.decide(&base, &c, &policy, now).unwrap();
    let fingerprint = compute_request_fingerprint(&base, &policy).unwrap();

    let budget = |id: &str, limit: u64| BudgetCheck {
        charter_id: c.draft.id.clone(),
        budget_id: id.into(),
        window_bucket: now / 60,
        limit,
        window_seconds: 60,
        increment: 1,
    };
    let variant = |tag: &str| {
        let mut envelope = winner.clone();
        envelope.decision_id = format!("{}-{tag}", winner.decision_id);
        envelope.idempotency_key = format!("{}-{tag}", winner.idempotency_key);
        envelope.nonce = format!("{}-{tag}", winner.nonce);
        envelope
    };

    // A stored decision debits the budget; replaying it does not debit again.
    let single = [budget("single", 1)];
    let first = variant("first");
    assert_eq!(
        store
            .persist_decision_with_budgets(&first, &proof, &fingerprint, &single)
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .persist_decision_with_budgets(&first, &proof, &fingerprint, &single)
            .unwrap(),
        None,
        "replay must not be charged or refused"
    );
    // The budget is now spent: the next decision is refused and not stored.
    let second = variant("second");
    assert_eq!(
        store
            .persist_decision_with_budgets(&second, &proof, &fingerprint, &single)
            .unwrap(),
        Some((1, 60))
    );
    assert_eq!(store.fetch_decision(&second.decision_id).unwrap(), None);

    // A write that fails (nonce replay) rolls its debit back.
    let fragile = [budget("fragile", 1)];
    let mut replayed = variant("replayed");
    replayed.nonce = first.nonce.clone();
    assert!(matches!(
        store.persist_decision_with_budgets(&replayed, &proof, &fingerprint, &fragile),
        Err(NodeError::Contract(_))
    ));
    assert_eq!(
        store
            .persist_decision_with_budgets(&variant("after"), &proof, &fingerprint, &fragile)
            .unwrap(),
        None,
        "the failed write must not have consumed the budget"
    );

    // With two budgets, exceeding the second leaves the first untouched.
    let pair = [budget("pair-a", 1), budget("single", 1)];
    assert!(
        store
            .persist_decision_with_budgets(&variant("pair"), &proof, &fingerprint, &pair)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        store
            .persist_decision_with_budgets(
                &variant("pair-a-only"),
                &proof,
                &fingerprint,
                &[budget("pair-a", 1)]
            )
            .unwrap(),
        None
    );

    // Twenty concurrent decisions against a limit of five: exactly five are stored.
    let shared = [budget("shared", 5)];
    let handles: Vec<_> = (0..20)
        .map(|worker| {
            let store = std::sync::Arc::clone(&store);
            let envelope = variant(&format!("c{worker}"));
            let (proof, fingerprint, shared) = (proof.clone(), fingerprint.clone(), shared.clone());
            std::thread::spawn(move || {
                let outcome = store
                    .persist_decision_with_budgets(&envelope, &proof, &fingerprint, &shared)
                    .unwrap();
                (envelope.decision_id, outcome)
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(
        results.iter().filter(|(_, o)| o.is_none()).count(),
        5,
        "{results:?}"
    );
    for (decision_id, outcome) in &results {
        assert_eq!(
            store.fetch_decision(decision_id).unwrap().is_some(),
            outcome.is_none(),
            "stored iff debited: {decision_id}"
        );
    }
}
