//! Issuing, signing and enforcing decisions, and building the decision engine from keys.

use super::*;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DecisionApiInput {
    pub(crate) request: DecisionRequest,
    pub(crate) policy_id: String,
    #[serde(default)]
    pub(crate) expected_policy_hash: Option<String>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DecisionApiOutput {
    pub(crate) decision: aipc_decision::DecisionEnvelope,
    pub(crate) self_check: aipc_decision::DecisionSelfCheck,
}

pub(crate) fn issue_decision<B: NodeBackend + ?Sized>(
    backend: &B,
    engine: &DecisionEngine,
    input: DecisionApiInput,
) -> Result<DecisionApiOutput, ApiError> {
    let policy = backend
        .fetch_decision_policy(&input.policy_id)
        .map_err(map_node_error)?
        .ok_or_else(|| ApiError::unprocessable("decision policy is not registered"))?;
    if let Some(expected) = &input.expected_policy_hash {
        if expected != &policy.semantic_hash {
            return Err(ApiError::unprocessable(
                "expectedPolicyHash does not match registered policy",
            ));
        }
    }
    let request_fingerprint = compute_request_fingerprint(&input.request, &policy)
        .map_err(|error| ApiError::unprocessable(error.to_string()))?;

    if let Some((existing, existing_fp)) = backend
        .decision_by_idempotency_key(&input.request.idempotency_key)
        .map_err(map_node_error)?
    {
        if existing_fp.as_deref() != Some(request_fingerprint.as_str()) {
            return Err(ApiError::conflict(
                "idempotency key already binds a different decision request",
            ));
        }
        let proof = backend
            .fetch_decision_self_check(&existing.decision_id)
            .map_err(map_node_error)?
            .ok_or_else(|| ApiError::unprocessable("stored decision self-check is missing"))?;
        return Ok(DecisionApiOutput {
            decision: existing,
            self_check: proof,
        });
    }

    let charter = backend
        .fetch_charter(&input.request.charter_id)
        .map_err(map_node_error)?
        .ok_or_else(|| ApiError::unprocessable("Charter is not registered"))?;
    let ancestors = backend
        .fetch_charter_ancestors(&charter)
        .map_err(map_node_error)?;
    let engine = engine
        .clone()
        .with_constitution(backend.constitution().clone());

    let server_now = now_epoch();
    let empty_usage = BTreeMap::new();
    let (mut decision, mut self_check) = engine
        .decide_with_context(
            &input.request,
            &charter,
            &ancestors,
            &policy,
            server_now,
            &empty_usage,
        )
        .map_err(|error| ApiError::unprocessable(error.to_string()))?;

    // Budgets are debited in the same transaction that stores the decision: a permit
    // that cannot be recorded costs nothing, and a recorded permit is always paid for.
    let checks = if matches!(
        decision.effect,
        aipc_decision::DecisionEffect::Permit | aipc_decision::DecisionEffect::Transform
    ) {
        let payload_bytes = serde_json::to_vec(&input.request.payload)
            .map_err(|error| ApiError::unprocessable(error.to_string()))?;
        let mut all_charters = Vec::with_capacity(1 + ancestors.len());
        all_charters.push(&charter);
        all_charters.extend(ancestors.iter());
        required_budget_checks(&all_charters, payload_bytes.len() as u64, server_now)
    } else {
        Vec::new()
    };
    if backend
        .persist_decision(&decision, &self_check, &request_fingerprint, &checks)
        .map_err(map_node_error)?
        .is_some()
    {
        // Over budget: nothing was stored. Issue and record the rate-limited decision.
        let mut exceeded_usage = BTreeMap::new();
        for check in &checks {
            exceeded_usage.insert(
                (
                    check.charter_id.clone(),
                    check.budget_id.clone(),
                    check.window_bucket,
                ),
                check.limit,
            );
        }
        (decision, self_check) = engine
            .decide_with_context(
                &input.request,
                &charter,
                &ancestors,
                &policy,
                server_now,
                &exceeded_usage,
            )
            .map_err(|error| ApiError::unprocessable(error.to_string()))?;
        backend
            .persist_decision(&decision, &self_check, &request_fingerprint, &[])
            .map_err(map_node_error)?;
    }
    Ok(DecisionApiOutput {
        decision,
        self_check,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EnforcementApiInput {
    pub(crate) decision_id: String,
    pub(crate) payload: Value,
    pub(crate) tool_schema_hash: String,
    pub(crate) adapter_id: String,
    pub(crate) adapter_kind: AdapterKind,
    pub(crate) behavior: String,
}

pub(crate) fn enforce_decision<B: NodeBackend + ?Sized>(
    backend: &B,
    coordinator: &mut EnforcementCoordinator,
    input: EnforcementApiInput,
) -> Result<EnforcementResult, ApiError> {
    if let Some(mut existing) = backend
        .fetch_enforcement(&input.decision_id)
        .map_err(map_node_error)?
    {
        existing.outcome = EnforcementOutcome::IdempotentReplay;
        existing.self_check.replay_state = "persistent_idempotent_replay".into();
        existing.self_check.observed_outcome = EnforcementOutcome::IdempotentReplay;
        existing.self_check.consistent = true;
        return Ok(existing);
    }
    let decision = backend
        .fetch_decision(&input.decision_id)
        .map_err(map_node_error)?
        .ok_or_else(|| ApiError::unprocessable("decision is not registered"))?;
    let charter = backend
        .fetch_charter(&decision.charter_id)
        .map_err(map_node_error)?
        .ok_or_else(|| ApiError::unprocessable("decision Charter is not registered"))?;
    let ancestors = backend
        .fetch_charter_ancestors(&charter)
        .map_err(map_node_error)?;
    let mut adapter = make_adapter(&input)?;
    let result = coordinator
        .enforce(
            &decision,
            &charter,
            &ancestors,
            backend.constitution(),
            &input.payload,
            &input.tool_schema_hash,
            now_epoch(),
            &mut adapter,
        )
        .map_err(|error| ApiError::unprocessable(error.to_string()))?;
    backend
        .persist_enforcement(&result)
        .map_err(map_node_error)?;
    Ok(result)
}

pub(crate) fn enforce_decision_locked<B: NodeBackend + ?Sized>(
    backend: &B,
    coordinator: &Mutex<EnforcementCoordinator>,
    input: EnforcementApiInput,
) -> Result<EnforcementResult, ApiError> {
    if let Some(mut existing) = backend
        .fetch_enforcement(&input.decision_id)
        .map_err(map_node_error)?
    {
        existing.outcome = EnforcementOutcome::IdempotentReplay;
        existing.self_check.replay_state = "persistent_idempotent_replay".into();
        existing.self_check.observed_outcome = EnforcementOutcome::IdempotentReplay;
        existing.self_check.consistent = true;
        return Ok(existing);
    }
    let decision = backend
        .fetch_decision(&input.decision_id)
        .map_err(map_node_error)?
        .ok_or_else(|| ApiError::unprocessable("decision is not registered"))?;
    let charter = backend
        .fetch_charter(&decision.charter_id)
        .map_err(map_node_error)?
        .ok_or_else(|| ApiError::unprocessable("decision Charter is not registered"))?;
    let ancestors = backend
        .fetch_charter_ancestors(&charter)
        .map_err(map_node_error)?;
    let mut adapter = make_adapter(&input)?;
    let result = {
        let mut guard = coordinator
            .lock()
            .map_err(|_| ApiError::internal("enforcement coordinator lock poisoned"))?;
        guard
            .enforce(
                &decision,
                &charter,
                &ancestors,
                backend.constitution(),
                &input.payload,
                &input.tool_schema_hash,
                now_epoch(),
                &mut adapter,
            )
            .map_err(|error| ApiError::unprocessable(error.to_string()))?
    };
    backend
        .persist_enforcement(&result)
        .map_err(map_node_error)?;
    Ok(result)
}

pub(crate) fn make_adapter(input: &EnforcementApiInput) -> Result<TestAdapter, ApiError> {
    let mut adapter = TestAdapter::healthy(&input.adapter_id, input.adapter_kind);
    match input.behavior.as_str() {
        "healthy" => {}
        "fail_before_apply" => adapter.fail_before_apply = true,
        "apply_without_ack" => adapter.acknowledge = false,
        "irreversible_without_ack" => {
            adapter.acknowledge = false;
            adapter.reversible = false;
        }
        _ => {
            return Err(ApiError::unprocessable(
                "unsupported reference adapter behavior",
            ));
        }
    }
    Ok(adapter)
}

/// Private key bundle written by `aipc-authority-keys keygen` (never the trust file).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DecisionKeyBundle {
    pub(crate) schema_version: String,
    pub(crate) issuer_id: String,
    pub(crate) key_id: String,
    pub(crate) ecdsa_p384_secret_hex: String,
    pub(crate) ml_dsa_65_seed_hex: String,
}

/// Builds the engine that signs this Node's decisions.
///
/// `AIPC_DECISION_KEY_FILE` (a hybrid key bundle from `aipc-authority-keys keygen`)
/// selects asymmetric ECDSA P-384 + ML-DSA-65 signatures; the bundle's issuer becomes
/// the decision `signerId`. Without it the Node falls back to the v2 shared-key MAC in
/// `AIPC_DECISION_SIGNING_KEY`, which any verifier can forge.
pub(crate) fn decision_engine() -> Result<DecisionEngine, String> {
    if let Some(path) = std::env::var_os("AIPC_DECISION_KEY_FILE").filter(|v| !v.is_empty()) {
        let text = std::fs::read_to_string(&path).map_err(|error| {
            format!(
                "cannot read AIPC_DECISION_KEY_FILE {}: {error}",
                std::path::Path::new(&path).display()
            )
        })?;
        let engine = decision_engine_from_bundle(&text)?;
        let Some(trust_path) =
            std::env::var_os("AIPC_DECISION_TRUST_FILE").filter(|v| !v.is_empty())
        else {
            return Ok(engine);
        };
        let trust = std::fs::read_to_string(&trust_path).map_err(|error| {
            format!(
                "cannot read AIPC_DECISION_TRUST_FILE {}: {error}",
                std::path::Path::new(&trust_path).display()
            )
        })?;
        return decision_engine_with_trust(engine, &trust);
    }
    let value = std::env::var("AIPC_DECISION_SIGNING_KEY").map_err(|_| {
        "AIPC_DECISION_KEY_FILE (recommended) or AIPC_DECISION_SIGNING_KEY is required".to_owned()
    })?;
    if value.len() < 32 {
        return Err("AIPC_DECISION_SIGNING_KEY must contain at least 32 bytes".into());
    }
    eprintln!(
        "warning: decisions are authenticated with the shared-key scheme hmac-sha256-jcs-v2; set AIPC_DECISION_KEY_FILE for asymmetric signatures"
    );
    DecisionEngine::new("aipc-node", value.as_bytes()).map_err(|error| error.to_string())
}

/// Adds the public keys of earlier decision keys (the trust file `aipc-authority-keys rotate`
/// maintains), so decisions signed before a rotation still verify.
pub(crate) fn decision_engine_with_trust(
    engine: DecisionEngine,
    text: &str,
) -> Result<DecisionEngine, String> {
    let trust: aipc_authority::AuthorityTrustStore = serde_json::from_str(text)
        .map_err(|error| format!("invalid AIPC_DECISION_TRUST_FILE: {error}"))?;
    let active = engine.signing_key_ids();
    let signer_id = engine.signer_id.clone();
    if !trust
        .keys
        .iter()
        .any(|key| key.issuer_id == signer_id && active.contains(&key.key_id))
    {
        // A trust file that does not know the active key is the wrong file, or one that was
        // not updated by the rotation; verifiers reading it would reject every new decision.
        return Err(format!(
            "AIPC_DECISION_TRUST_FILE does not list the active decision key {} of {signer_id}",
            active.join(", ")
        ));
    }
    let (engine, _) = engine
        .with_previous_keys(trust.keys)
        .map_err(|error| error.to_string())?;
    Ok(engine)
}

pub(crate) fn decision_engine_from_bundle(text: &str) -> Result<DecisionEngine, String> {
    let bundle: DecisionKeyBundle = serde_json::from_str(text)
        .map_err(|error| format!("invalid decision key bundle: {error}"))?;
    if bundle.schema_version != "aipc.authority-key-bundle.v2" {
        return Err(format!(
            "unsupported decision key bundle schemaVersion: {}",
            bundle.schema_version
        ));
    }
    let signers = vec![
        aipc_authority::AuthoritySigner::ecdsa_p384_from_hex(
            &bundle.key_id,
            &bundle.issuer_id,
            &bundle.ecdsa_p384_secret_hex,
        )
        .map_err(|error| error.to_string())?,
        aipc_authority::AuthoritySigner::ml_dsa_65_from_hex(
            &bundle.key_id,
            &bundle.issuer_id,
            &bundle.ml_dsa_65_seed_hex,
        )
        .map_err(|error| error.to_string())?,
    ];
    DecisionEngine::with_hybrid_signers(bundle.issuer_id, signers)
        .map_err(|error| error.to_string())
}
