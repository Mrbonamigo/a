use std::collections::BTreeMap;

use aipc_authority::{
    AuthorityDisposition, CharterEnvelope, CharterStatus, ConstitutionAuthorityPolicy,
    verify_charter_chain,
};
use aipc_decision::{
    DecisionEffect, DecisionEnvelope, DecisionError, DecisionVerifier, Obligation, ReplayGuard,
    ReplayOutcome, validate_for_enforcement_with,
};
use aipl_ir::sha256_digest;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const ENFORCEMENT_PROTOCOL_VERSION: &str = "aipc.enforcement.v2";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdapterKind {
    Mcp,
    Http,
    Kubernetes,
    Webhook,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementOutcome {
    Applied,
    Blocked,
    Transformed,
    RateLimited,
    AwaitingApproval,
    Compensated,
    FailedClosed,
    FailedUncompensated,
    IdempotentReplay,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdapterReceipt {
    pub adapter_id: String,
    pub external_action_id: Option<String>,
    pub applied: bool,
    pub acknowledged: bool,
    pub reversible: bool,
    pub observed_payload_sha256: Option<String>,
    pub detail: String,
}

pub trait EnforcementAdapter {
    fn id(&self) -> &str;
    fn kind(&self) -> AdapterKind;
    fn apply(
        &mut self,
        action: &str,
        resource: &str,
        payload: &Value,
    ) -> Result<AdapterReceipt, AdapterFailure>;
    fn compensate(
        &mut self,
        external_action_id: &str,
        action: &str,
    ) -> Result<AdapterReceipt, AdapterFailure>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObligationExecution {
    pub kind: String,
    pub status: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Acknowledgement {
    pub decision_id: String,
    pub adapter_id: String,
    pub external_action_id: Option<String>,
    pub applied: bool,
    pub acknowledged: bool,
    pub observed_payload_sha256: Option<String>,
    pub acknowledged_at_epoch: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompensationRecord {
    pub decision_id: String,
    pub original_external_action_id: String,
    pub compensation_action: String,
    pub completed: bool,
    pub detail: String,
}

/// What the coordinator observed while enforcing a decision, and whether the observed
/// outcome is consistent with the decided effect. A self-check by the enforcing code, not
/// a proof and not an independent observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnforcementSelfCheck {
    pub schema_version: String,
    pub decision_id: String,
    pub decision_signature_verified: bool,
    pub replay_state: String,
    pub expected_effect: DecisionEffect,
    pub observed_outcome: EnforcementOutcome,
    pub external_action_attempted: bool,
    pub acknowledgement_observed: bool,
    pub compensation_completed: bool,
    pub limitations: Vec<String>,
    pub consistent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnforcementResult {
    pub schema_version: String,
    pub decision_id: String,
    pub adapter_id: String,
    pub adapter_kind: AdapterKind,
    pub outcome: EnforcementOutcome,
    pub obligation_executions: Vec<ObligationExecution>,
    pub acknowledgement: Option<Acknowledgement>,
    pub compensation: Option<CompensationRecord>,
    pub self_check: EnforcementSelfCheck,
}

pub struct EnforcementCoordinator {
    verifier: DecisionVerifier,
    replay: ReplayGuard,
    results: BTreeMap<String, EnforcementResult>,
}

impl EnforcementCoordinator {
    pub fn new(verification_key: impl AsRef<[u8]>) -> Result<Self, EnforcementError> {
        let key = verification_key.as_ref();
        if key.len() < 32 {
            return Err(EnforcementError::Contract(
                "decision verification key must contain at least 32 bytes".into(),
            ));
        }
        Ok(Self::with_verifier(DecisionVerifier::Hmac(key.to_vec())))
    }

    /// Coordinator that accepts decisions under the verifier's scheme only. With
    /// `DecisionVerifier::Hybrid` it holds public keys and cannot mint decisions.
    pub fn with_verifier(verifier: DecisionVerifier) -> Self {
        Self {
            verifier,
            replay: ReplayGuard::default(),
            results: BTreeMap::new(),
        }
    }

    pub fn enforce(
        &mut self,
        decision: &DecisionEnvelope,
        charter: &CharterEnvelope,
        ancestors: &[CharterEnvelope],
        constitution: &ConstitutionAuthorityPolicy,
        payload: &Value,
        expected_tool_schema_hash: &str,
        now_epoch: i64,
        adapter: &mut dyn EnforcementAdapter,
    ) -> Result<EnforcementResult, EnforcementError> {
        validate_for_enforcement_with(
            decision,
            &self.verifier,
            now_epoch,
            expected_tool_schema_hash,
            payload,
        )
        .map_err(EnforcementError::Decision)?;
        validate_live_charter(decision, charter, ancestors, constitution, now_epoch)?;
        let replay = self
            .replay
            .accept(decision)
            .map_err(EnforcementError::Decision)?;
        if replay == ReplayOutcome::IdempotentReplay {
            if let Some(existing) = self.results.get(&decision.decision_id) {
                let mut result = existing.clone();
                result.outcome = EnforcementOutcome::IdempotentReplay;
                result.self_check.replay_state = "idempotent_replay".into();
                result.self_check.observed_outcome = EnforcementOutcome::IdempotentReplay;
                result.self_check.consistent = true;
                return Ok(result);
            }
        }
        let mut obligations = execute_pre_obligations(&decision.obligations);
        let mut acknowledgement = None;
        let mut compensation = None;
        let mut action_attempted = false;
        let outcome = match decision.effect {
            DecisionEffect::Forbid | DecisionEffect::Quarantine => EnforcementOutcome::Blocked,
            DecisionEffect::Defer => EnforcementOutcome::AwaitingApproval,
            DecisionEffect::RateLimited => EnforcementOutcome::RateLimited,
            DecisionEffect::Permit | DecisionEffect::Transform => {
                action_attempted = true;
                let effective_payload = if decision.effect == DecisionEffect::Transform {
                    transform_payload(payload, transform_profile(&decision.obligations)?)
                } else {
                    payload.clone()
                };
                match adapter.apply(&decision.action, &decision.resource, &effective_payload) {
                    Err(error) => {
                        obligations.push(ObligationExecution {
                            kind: "adapter".into(),
                            status: "failed_closed".into(),
                            detail: error.detail,
                        });
                        EnforcementOutcome::FailedClosed
                    }
                    Ok(receipt) => {
                        acknowledgement = Some(Acknowledgement {
                            decision_id: decision.decision_id.clone(),
                            adapter_id: receipt.adapter_id.clone(),
                            external_action_id: receipt.external_action_id.clone(),
                            applied: receipt.applied,
                            acknowledged: receipt.acknowledged,
                            observed_payload_sha256: receipt.observed_payload_sha256.clone(),
                            acknowledged_at_epoch: now_epoch,
                        });
                        if receipt.applied && receipt.acknowledged {
                            if decision.effect == DecisionEffect::Transform {
                                EnforcementOutcome::Transformed
                            } else {
                                EnforcementOutcome::Applied
                            }
                        } else if receipt.applied {
                            compensate_after_missing_ack(
                                decision,
                                adapter,
                                &receipt,
                                &mut compensation,
                                &mut obligations,
                            )?
                        } else {
                            EnforcementOutcome::FailedClosed
                        }
                    }
                }
            }
        };
        let ack_observed = acknowledgement.as_ref().is_some_and(|value| {
            value.applied && value.acknowledged && value.observed_payload_sha256.is_some()
        });
        let compensation_completed = compensation.as_ref().is_some_and(|value| value.completed);
        finalize_obligations(&mut obligations, outcome, ack_observed);
        let obligations_satisfied = obligations.iter().all(|item| {
            !matches!(item.status.as_str(), "required" | "planned" | "failed")
                && (item.status != "pending" || outcome == EnforcementOutcome::AwaitingApproval)
        });
        let consistent = self_consistent(
            decision.effect,
            outcome,
            action_attempted,
            ack_observed,
            compensation_completed,
        ) && obligations_satisfied;
        let result = EnforcementResult {
            schema_version: ENFORCEMENT_PROTOCOL_VERSION.into(), decision_id:decision.decision_id.clone(),adapter_id:adapter.id().into(),adapter_kind:adapter.kind(),outcome,obligation_executions:obligations,acknowledgement,compensation,
            self_check: EnforcementSelfCheck { schema_version:"aipc.enforcement-self-check.v3".into(),decision_id:decision.decision_id.clone(),decision_signature_verified:true,replay_state:"accepted".into(),expected_effect:decision.effect,observed_outcome:outcome,external_action_attempted:action_attempted,acknowledgement_observed:ack_observed,compensation_completed,limitations:vec!["The self-check covers the declared adapter boundary and its acknowledgement; independent observation is added by the evidence plane.".into()],consistent },
        };
        self.results
            .insert(decision.decision_id.clone(), result.clone());
        Ok(result)
    }
}

fn validate_live_charter(
    decision: &DecisionEnvelope,
    charter: &CharterEnvelope,
    ancestors: &[CharterEnvelope],
    constitution: &ConstitutionAuthorityPolicy,
    now_epoch: i64,
) -> Result<(), EnforcementError> {
    if charter.draft.id != decision.charter_id
        || charter.draft.principal.id != decision.principal_id
    {
        return Err(EnforcementError::CharterInvalid(
            "charter identity does not match decision".into(),
        ));
    }
    if charter.status != CharterStatus::Active {
        return Err(EnforcementError::CharterInvalid(
            "charter is no longer active".into(),
        ));
    }
    if charter.content_sha256 != decision.charter_hash {
        return Err(EnforcementError::CharterInvalid(
            "charter content hash changed after decision issuance".into(),
        ));
    }
    let verification = verify_charter_chain(charter, ancestors, now_epoch, constitution);
    if !verification.verifiable || verification.disposition != AuthorityDisposition::Permit {
        let codes: Vec<_> = verification
            .issues
            .iter()
            .map(|issue| issue.code.as_str())
            .collect();
        return Err(EnforcementError::CharterInvalid(format!(
            "charter failed live revalidation: {}",
            codes.join(", ")
        )));
    }
    Ok(())
}

fn finalize_obligations(
    obligations: &mut [ObligationExecution],
    outcome: EnforcementOutcome,
    acknowledgement_observed: bool,
) {
    for obligation in obligations {
        match obligation.kind.as_str() {
            "acknowledge" => {
                obligation.status = if acknowledgement_observed {
                    "completed"
                } else {
                    "failed"
                }
                .into();
            }
            "transform" => {
                obligation.status = if outcome == EnforcementOutcome::Transformed {
                    "completed"
                } else {
                    "failed"
                }
                .into();
            }
            _ => {}
        }
    }
}

fn execute_pre_obligations(obligations: &[Obligation]) -> Vec<ObligationExecution> {
    obligations
        .iter()
        .map(|obligation| match obligation {
            Obligation::Audit { level } => ObligationExecution {
                kind: "audit".into(),
                status: "recorded".into(),
                detail: level.clone(),
            },
            Obligation::Approval { roles } => ObligationExecution {
                kind: "approval".into(),
                status: "pending".into(),
                detail: roles.join(","),
            },
            Obligation::Transform { profile } => ObligationExecution {
                kind: "transform".into(),
                status: "planned".into(),
                detail: profile.clone(),
            },
            Obligation::RateLimit {
                limit,
                window_seconds,
            } => ObligationExecution {
                kind: "rate_limit".into(),
                status: "enforced".into(),
                detail: format!("{limit}/{window_seconds}s"),
            },
            Obligation::Acknowledge { deadline_seconds } => ObligationExecution {
                kind: "acknowledge".into(),
                status: "required".into(),
                detail: format!("{deadline_seconds}s"),
            },
            Obligation::Compensate { action } => ObligationExecution {
                kind: "compensate".into(),
                status: "armed".into(),
                detail: action.clone(),
            },
        })
        .collect()
}

fn transform_profile(obligations: &[Obligation]) -> Result<&str, EnforcementError> {
    obligations
        .iter()
        .find_map(|item| {
            if let Obligation::Transform { profile } = item {
                Some(profile.as_str())
            } else {
                None
            }
        })
        .ok_or_else(|| {
            EnforcementError::Contract("transform effect lacks transform obligation".into())
        })
}

fn transform_payload(payload: &Value, profile: &str) -> Value {
    match profile {
        "redact-pii" => redact(payload),
        _ => payload.clone(),
    }
}

fn redact(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, value)| {
                    let output =
                        if matches!(key.as_str(), "email" | "name" | "accountId" | "account_id") {
                            Value::String("[REDACTED]".into())
                        } else {
                            redact(value)
                        };
                    (key.clone(), output)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(redact).collect()),
        _ => value.clone(),
    }
}

fn compensate_after_missing_ack(
    decision: &DecisionEnvelope,
    adapter: &mut dyn EnforcementAdapter,
    receipt: &AdapterReceipt,
    compensation: &mut Option<CompensationRecord>,
    obligations: &mut Vec<ObligationExecution>,
) -> Result<EnforcementOutcome, EnforcementError> {
    let action = decision.obligations.iter().find_map(|item| {
        if let Obligation::Compensate { action } = item {
            Some(action.as_str())
        } else {
            None
        }
    });
    let Some(action) = action else {
        return Ok(EnforcementOutcome::FailedUncompensated);
    };
    let Some(external_id) = receipt.external_action_id.as_deref() else {
        return Ok(EnforcementOutcome::FailedUncompensated);
    };
    if !receipt.reversible {
        return Ok(EnforcementOutcome::FailedUncompensated);
    }
    let compensated = adapter
        .compensate(external_id, action)
        .map_err(EnforcementError::Adapter)?;
    let completed = compensated.applied && compensated.acknowledged;
    obligations.push(ObligationExecution {
        kind: "compensate".into(),
        status: if completed { "completed" } else { "failed" }.into(),
        detail: action.into(),
    });
    *compensation = Some(CompensationRecord {
        decision_id: decision.decision_id.clone(),
        original_external_action_id: external_id.into(),
        compensation_action: action.into(),
        completed,
        detail: compensated.detail,
    });
    Ok(if completed {
        EnforcementOutcome::Compensated
    } else {
        EnforcementOutcome::FailedUncompensated
    })
}

fn self_consistent(
    effect: DecisionEffect,
    outcome: EnforcementOutcome,
    attempted: bool,
    ack: bool,
    compensated: bool,
) -> bool {
    match effect {
        DecisionEffect::Forbid | DecisionEffect::Quarantine => {
            outcome == EnforcementOutcome::Blocked && !attempted
        }
        DecisionEffect::Defer => outcome == EnforcementOutcome::AwaitingApproval && !attempted,
        DecisionEffect::RateLimited => outcome == EnforcementOutcome::RateLimited && !attempted,
        DecisionEffect::Permit => {
            matches!(outcome, EnforcementOutcome::Applied) && attempted && ack
                || outcome == EnforcementOutcome::Compensated && compensated
                || outcome == EnforcementOutcome::FailedClosed
        }
        DecisionEffect::Transform => {
            outcome == EnforcementOutcome::Transformed && attempted && ack
                || outcome == EnforcementOutcome::Compensated && compensated
                || outcome == EnforcementOutcome::FailedClosed
        }
    }
}

#[derive(Debug, Clone)]
pub struct TestAdapter {
    pub id: String,
    pub kind: AdapterKind,
    pub apply_calls: usize,
    pub compensate_calls: usize,
    pub fail_before_apply: bool,
    pub acknowledge: bool,
    pub reversible: bool,
}

impl TestAdapter {
    pub fn healthy(id: &str, kind: AdapterKind) -> Self {
        Self {
            id: id.into(),
            kind,
            apply_calls: 0,
            compensate_calls: 0,
            fail_before_apply: false,
            acknowledge: true,
            reversible: true,
        }
    }
}

impl EnforcementAdapter for TestAdapter {
    fn id(&self) -> &str {
        &self.id
    }
    fn kind(&self) -> AdapterKind {
        self.kind
    }
    fn apply(
        &mut self,
        _action: &str,
        _resource: &str,
        payload: &Value,
    ) -> Result<AdapterReceipt, AdapterFailure> {
        self.apply_calls += 1;
        if self.fail_before_apply {
            return Err(AdapterFailure {
                detail: "adapter rejected before external action".into(),
            });
        }
        let hash = sha256_digest(&serde_json::to_vec(payload).expect("payload JSON"));
        Ok(AdapterReceipt {
            adapter_id: self.id.clone(),
            external_action_id: Some(format!("{}-action-{}", self.id, self.apply_calls)),
            applied: true,
            acknowledged: self.acknowledge,
            reversible: self.reversible,
            observed_payload_sha256: Some(hash),
            detail: "adapter action observed".into(),
        })
    }
    fn compensate(
        &mut self,
        external_action_id: &str,
        action: &str,
    ) -> Result<AdapterReceipt, AdapterFailure> {
        self.compensate_calls += 1;
        Ok(AdapterReceipt {
            adapter_id: self.id.clone(),
            external_action_id: Some(format!("compensation:{external_action_id}")),
            applied: true,
            acknowledged: true,
            reversible: false,
            observed_payload_sha256: None,
            detail: format!("{action} completed"),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterFailure {
    pub detail: String,
}
#[derive(Debug)]
pub enum EnforcementError {
    Contract(String),
    CharterInvalid(String),
    Decision(DecisionError),
    Adapter(AdapterFailure),
}
impl std::fmt::Display for EnforcementError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for EnforcementError {}

#[cfg(test)]
mod tests {
    use super::*;
    use aipc_authority::{
        AuthoritySigner, AuthorityTrustStore, CharterDraft, CharterEnvelope,
        ConstitutionAuthorityPolicy, PrincipalIdentity, PrincipalKind, RevocationRecord,
        apply_revocation,
    };
    use aipc_decision::{
        DecisionEngine, DecisionPolicy, DecisionRequest, DecisionRule, DecisionSelfCheck,
        RuleOutcome,
    };

    const KEY: &[u8] = b"01234567890123456789012345678901";

    fn signer() -> AuthoritySigner {
        AuthoritySigner::ecdsa_p384("test-authority-key", "issuer", &[7u8; 48]).unwrap()
    }

    fn signer_mldsa() -> AuthoritySigner {
        AuthoritySigner::ml_dsa_65("test-authority-key", "issuer", &[7u8; 32]).unwrap()
    }

    fn constitution() -> ConstitutionAuthorityPolicy {
        ConstitutionAuthorityPolicy {
            trusted_authorities: AuthorityTrustStore::default()
                .with_key(signer().trusted_key())
                .with_key(signer_mldsa().trusted_key()),
            ..ConstitutionAuthorityPolicy::default()
        }
    }

    fn decision(
        outcome: RuleOutcome,
        action: &str,
        request_id: &str,
    ) -> (
        DecisionEnvelope,
        CharterEnvelope,
        ConstitutionAuthorityPolicy,
        Value,
        DecisionSelfCheck,
    ) {
        let auth_signer = signer();
        let auth_mldsa = signer_mldsa();
        let mut charter = CharterEnvelope::issue_signed(
            CharterDraft {
                id: "c".into(),
                version: "1".into(),
                principal: PrincipalIdentity {
                    id: "agent".into(),
                    kind: PrincipalKind::Workload,
                    provider: "local".into(),
                    subject: "agent".into(),
                    active: true,
                },
                owner_id: Some("owner".into()),
                sponsor_id: Some("sponsor".into()),
                purpose: Some("Operate record".into()),
                capabilities: vec![action.into()],
                prohibitions: vec![],
                budgets: vec![],
                parent_charter_id: None,
                delegated_by: None,
                issued_at_epoch: 100,
                expires_at_epoch: 1000,
                attributes: Default::default(),
            },
            &auth_signer,
        )
        .unwrap();
        charter.add_signature(&auth_mldsa).unwrap();
        let payload = serde_json::json!({"email":"person@example.com","value":"ok"});
        let request = DecisionRequest {
            request_id: request_id.into(),
            principal_id: "agent".into(),
            charter_id: "c".into(),
            action: action.into(),
            resource: "record".into(),
            payload: payload.clone(),
            tool_schema_hash: format!("sha256:{}", "a".repeat(64)),
            nonce: format!("nonce-{request_id}"),
            idempotency_key: format!("idem-{request_id}"),
            requested_at_epoch: 500,
            context: serde_json::Value::Null,
            resource_attributes: serde_json::Value::Null,
        };
        let policy = DecisionPolicy {
            data_classes: Vec::new(),
            id: "p".into(),
            semantic_hash: format!("sha256:{}", "b".repeat(64)),
            rules: vec![DecisionRule {
                id: "rule".into(),
                action: action.into(),
                resource: "record".into(),
                outcome,
                condition: None,
                layer: Default::default(),
            }],
        };
        let policy_constitution = constitution();
        let (envelope, proof) = DecisionEngine::new("node", KEY)
            .unwrap()
            .with_constitution(policy_constitution.clone())
            .decide(&request, &charter, &policy, 500)
            .unwrap();
        (envelope, charter, policy_constitution, payload, proof)
    }
    #[test]
    fn forbid_is_blocked_without_external_call() {
        let (decision, charter, const_policy, payload, _) = decision(
            RuleOutcome::Forbid {
                reason: "blocked".into(),
            },
            "delete",
            "block",
        );
        let mut adapter = TestAdapter::healthy("http", AdapterKind::Http);
        let result = EnforcementCoordinator::new(KEY)
            .unwrap()
            .enforce(
                &decision,
                &charter,
                &[],
                &const_policy,
                &payload,
                &decision.tool_schema_hash,
                500,
                &mut adapter,
            )
            .unwrap();
        assert_eq!(result.outcome, EnforcementOutcome::Blocked);
        assert_eq!(adapter.apply_calls, 0);
        assert!(result.self_check.consistent);
    }
    #[test]
    fn transform_changes_observed_payload() {
        let (decision, charter, const_policy, payload, _) = decision(
            RuleOutcome::Transform {
                profile: "redact-pii".into(),
                obligations: vec![Obligation::Acknowledge {
                    deadline_seconds: 5,
                }],
            },
            "draft",
            "transform",
        );
        let original = sha256_digest(&serde_json::to_vec(&payload).unwrap());
        let mut adapter = TestAdapter::healthy("mcp", AdapterKind::Mcp);
        let result = EnforcementCoordinator::new(KEY)
            .unwrap()
            .enforce(
                &decision,
                &charter,
                &[],
                &const_policy,
                &payload,
                &decision.tool_schema_hash,
                500,
                &mut adapter,
            )
            .unwrap();
        assert_eq!(result.outcome, EnforcementOutcome::Transformed);
        assert!(result.obligation_executions.iter().all(|item| {
            item.status != "planned" && item.status != "required" && item.status != "failed"
        }));
        assert_ne!(
            result
                .acknowledgement
                .unwrap()
                .observed_payload_sha256
                .unwrap(),
            original
        );
        assert!(result.self_check.consistent);
    }
    #[test]
    fn missing_ack_triggers_compensation() {
        let (decision, charter, const_policy, payload, _) = decision(
            RuleOutcome::Permit {
                obligations: vec![Obligation::Compensate {
                    action: "undo".into(),
                }],
            },
            "write",
            "compensate",
        );
        let mut adapter = TestAdapter::healthy("webhook", AdapterKind::Webhook);
        adapter.acknowledge = false;
        let result = EnforcementCoordinator::new(KEY)
            .unwrap()
            .enforce(
                &decision,
                &charter,
                &[],
                &const_policy,
                &payload,
                &decision.tool_schema_hash,
                500,
                &mut adapter,
            )
            .unwrap();
        assert_eq!(result.outcome, EnforcementOutcome::Compensated);
        assert_eq!(adapter.compensate_calls, 1);
        assert!(result.self_check.consistent);
    }
    #[test]
    fn failure_before_apply_is_fail_closed() {
        let (decision, charter, const_policy, payload, _) = decision(
            RuleOutcome::Permit {
                obligations: vec![],
            },
            "apply",
            "fail-closed",
        );
        let mut adapter = TestAdapter::healthy("k8s", AdapterKind::Kubernetes);
        adapter.fail_before_apply = true;
        let result = EnforcementCoordinator::new(KEY)
            .unwrap()
            .enforce(
                &decision,
                &charter,
                &[],
                &const_policy,
                &payload,
                &decision.tool_schema_hash,
                500,
                &mut adapter,
            )
            .unwrap();
        assert_eq!(result.outcome, EnforcementOutcome::FailedClosed);
        assert!(result.self_check.consistent);
    }
    #[test]
    fn identical_retry_is_idempotent() {
        let (decision, charter, const_policy, payload, _) = decision(
            RuleOutcome::Permit {
                obligations: vec![],
            },
            "read",
            "retry",
        );
        let mut adapter = TestAdapter::healthy("http", AdapterKind::Http);
        let mut coordinator = EnforcementCoordinator::new(KEY).unwrap();
        coordinator
            .enforce(
                &decision,
                &charter,
                &[],
                &const_policy,
                &payload,
                &decision.tool_schema_hash,
                500,
                &mut adapter,
            )
            .unwrap();
        let retry = coordinator
            .enforce(
                &decision,
                &charter,
                &[],
                &const_policy,
                &payload,
                &decision.tool_schema_hash,
                500,
                &mut adapter,
            )
            .unwrap();
        assert_eq!(retry.outcome, EnforcementOutcome::IdempotentReplay);
        assert_eq!(adapter.apply_calls, 1);
    }

    #[test]
    fn substituted_tool_schema_fails_before_adapter() {
        let (decision, charter, const_policy, payload, _) = decision(
            RuleOutcome::Permit {
                obligations: vec![],
            },
            "read",
            "schema-substitution",
        );
        let mut adapter = TestAdapter::healthy("mcp", AdapterKind::Mcp);
        let error = EnforcementCoordinator::new(KEY).unwrap().enforce(
            &decision,
            &charter,
            &[],
            &const_policy,
            &payload,
            "sha256:substituted",
            500,
            &mut adapter,
        );
        assert!(matches!(
            error,
            Err(EnforcementError::Decision(
                DecisionError::ToolSchemaMismatch
            ))
        ));
        assert_eq!(adapter.apply_calls, 0);
    }

    #[test]
    fn revoked_or_altered_charter_blocks_enforcement_before_expiry() {
        let (decision, mut charter, const_policy, payload, _) = decision(
            RuleOutcome::Permit {
                obligations: vec![],
            },
            "read",
            "revoke-before-enforce",
        );
        let mut revocation = RevocationRecord {
            id: "rev-enforce-1".into(),
            subject_id: charter.draft.id.clone(),
            issuer_id: "issuer".into(),
            reason: "key compromise".into(),
            issued_at_epoch: 505,
            effective_at_epoch: 505,
            signatures: vec![],
        };
        revocation.sign(&signer()).unwrap();
        revocation.sign(&signer_mldsa()).unwrap();
        apply_revocation(
            &mut charter,
            &revocation,
            510,
            &const_policy.trusted_authorities,
        )
        .unwrap();

        let mut adapter = TestAdapter::healthy("http", AdapterKind::Http);
        let error = EnforcementCoordinator::new(KEY).unwrap().enforce(
            &decision,
            &charter,
            &[],
            &const_policy,
            &payload,
            &decision.tool_schema_hash,
            510,
            &mut adapter,
        );
        assert!(matches!(error, Err(EnforcementError::CharterInvalid(_))));
        assert_eq!(adapter.apply_calls, 0);
    }
}
