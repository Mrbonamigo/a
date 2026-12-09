use std::collections::{BTreeMap, BTreeSet};

use aipc_authority::{
    AuthorityDisposition, CharterEnvelope, ConstitutionAuthorityPolicy, verify_charter,
    verify_charter_chain,
};
use aipc_crypto::{constant_time_eq, hmac_sha256, sha256_digest};
use aipl_ir::{Declaration, GovernanceIr};
use aipl_types::{Effect, EvidenceKind, Policy as AiplPolicy, Requirement, UnitValue};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DECISION_PROTOCOL_VERSION: &str = "aipc.decision.v2";
pub const MAX_DECISION_TTL_SECONDS: i64 = 300;
pub const DEFAULT_MAX_CLOCK_SKEW_SECONDS: i64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionEffect {
    Permit,
    Forbid,
    Defer,
    Quarantine,
    Transform,
    RateLimited,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Obligation {
    Audit { level: String },
    Approval { roles: Vec<String> },
    Transform { profile: String },
    RateLimit { limit: u64, window_seconds: u64 },
    Acknowledge { deadline_seconds: u64 },
    Compensate { action: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuleOutcome {
    Permit {
        obligations: Vec<Obligation>,
    },
    Forbid {
        reason: String,
    },
    DeferForApproval {
        roles: Vec<String>,
    },
    Transform {
        profile: String,
        obligations: Vec<Obligation>,
    },
    RateLimit {
        limit: u64,
        window_seconds: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionRule {
    pub id: String,
    pub action: String,
    pub resource: String,
    pub outcome: RuleOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionPolicy {
    pub id: String,
    pub semantic_hash: String,
    pub rules: Vec<DecisionRule>,
}

impl DecisionPolicy {
    /// Deterministically lowers every `Policy` declaration in a `GovernanceIr` into runtime `DecisionPolicy`s.
    /// Fails closed on unsupported AIPL constructs, conditions, or migration ambiguities.
    pub fn from_governance_ir(ir: &GovernanceIr) -> Result<Vec<Self>, DecisionError> {
        if ir
            .compatibility
            .as_ref()
            .is_some_and(|compat| !compat.ambiguities.is_empty())
        {
            return Err(DecisionError::UnsupportedPolicyConstruct(
                "governance IR contains unresolved compatibility ambiguities".into(),
            ));
        }
        let ir_hash = ir.semantic_hash();
        let mut policies = Vec::new();
        for declaration in &ir.declarations {
            if let Declaration::Policy(policy) = declaration {
                policies.push(Self::from_policy(policy, &ir_hash)?);
            }
        }
        if policies.is_empty() {
            return Err(DecisionError::UnsupportedPolicyConstruct(
                "governance IR declares no policy".into(),
            ));
        }
        policies.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(policies)
    }

    /// Lowers a single typed AIPL `Policy` into a `DecisionPolicy` bound to `ir_semantic_hash`.
    pub fn from_policy(policy: &AiplPolicy, ir_semantic_hash: &str) -> Result<Self, DecisionError> {
        if policy.id.trim().is_empty() {
            return Err(DecisionError::UnsupportedPolicyConstruct(
                "policy id must not be empty".into(),
            ));
        }
        if policy.default_effect != Effect::Forbid {
            return Err(DecisionError::UnsupportedPolicyConstruct(format!(
                "policy {} must declare fail-closed default_effect = forbid",
                policy.id
            )));
        }
        if !ir_semantic_hash.starts_with("sha256:") {
            return Err(DecisionError::UnsupportedPolicyConstruct(
                "ir_semantic_hash must be SHA-256 qualified".into(),
            ));
        }
        let mut rules = Vec::new();
        for rule in &policy.rules {
            if rule.condition.is_some() {
                return Err(DecisionError::UnsupportedPolicyConstruct(format!(
                    "rule {} uses conditional `when` expressions which are not yet supported by runtime v2",
                    rule.id
                )));
            }
            if rule.target.actions.is_empty() || rule.target.resources.is_empty() {
                return Err(DecisionError::UnsupportedPolicyConstruct(format!(
                    "rule {} must declare non-empty target actions and resources",
                    rule.id
                )));
            }
            let outcome = lower_rule_outcome(rule)?;
            let mut pairs = BTreeSet::new();
            for action in &rule.target.actions {
                for resource in &rule.target.resources {
                    if action.trim().is_empty() || resource.trim().is_empty() {
                        return Err(DecisionError::UnsupportedPolicyConstruct(format!(
                            "rule {} contains empty target action or resource",
                            rule.id
                        )));
                    }
                    pairs.insert((action.clone(), resource.clone()));
                }
            }
            let single_pair = pairs.len() == 1;
            for (action, resource) in pairs {
                let id = if single_pair {
                    rule.id.clone()
                } else {
                    format!("{}::{action}::{resource}", rule.id)
                };
                rules.push(DecisionRule {
                    id,
                    action,
                    resource,
                    outcome: outcome.clone(),
                });
            }
        }
        rules.sort_by(|left, right| {
            (&left.id, &left.action, &left.resource).cmp(&(
                &right.id,
                &right.action,
                &right.resource,
            ))
        });
        Ok(Self {
            id: policy.id.clone(),
            semantic_hash: ir_semantic_hash.to_owned(),
            rules,
        })
    }

    /// Computes a deterministic SHA-256 digest over the policy's ID and sorted rules.
    pub fn compute_semantic_hash(&self) -> String {
        let mut sorted_rules = self.rules.clone();
        sorted_rules.sort_by(|left, right| {
            (&left.id, &left.action, &left.resource).cmp(&(
                &right.id,
                &right.action,
                &right.resource,
            ))
        });
        let canonical = serde_json::json!({
            "id": self.id,
            "rules": sorted_rules,
        });
        let bytes = serde_json::to_vec(&canonical).expect("DecisionPolicy canonical JSON");
        format!("sha256:{}", sha256_digest(&bytes))
    }
}

fn lower_rule_outcome(rule: &aipl_types::PolicyRule) -> Result<RuleOutcome, DecisionError> {
    let mut obligations = Vec::new();
    let mut approval_roles = Vec::new();

    for requirement in &rule.requirements {
        match requirement {
            Requirement::Audit { level } => {
                if level.trim().is_empty() {
                    return Err(DecisionError::UnsupportedPolicyConstruct(format!(
                        "rule {} has empty audit level",
                        rule.id
                    )));
                }
                obligations.push(Obligation::Audit {
                    level: level.clone(),
                });
            }
            Requirement::Approval { mode, roles } => {
                if mode.trim().is_empty() || roles.is_empty() {
                    return Err(DecisionError::UnsupportedPolicyConstruct(format!(
                        "rule {} has incomplete approval requirement",
                        rule.id
                    )));
                }
                for role in roles {
                    if !approval_roles.contains(role) {
                        approval_roles.push(role.clone());
                    }
                }
            }
            Requirement::Evidence { requirement } => {
                obligations.push(Obligation::Audit {
                    level: format!("evidence:{}", evidence_kind_label(requirement.kind)),
                });
                if let Some(deadline_seconds) = requirement.maximum_age_seconds {
                    obligations.push(Obligation::Acknowledge { deadline_seconds });
                }
            }
            Requirement::MaximumRisk { level } => {
                if !matches!(level.as_str(), "low" | "medium" | "high" | "critical") {
                    return Err(DecisionError::UnsupportedPolicyConstruct(format!(
                        "rule {} specifies unsupported max_risk level {level}",
                        rule.id
                    )));
                }
                obligations.push(Obligation::Audit {
                    level: format!("max_risk:{level}"),
                });
            }
        }
    }

    match rule.effect {
        Effect::Forbid => Ok(RuleOutcome::Forbid {
            reason: rule
                .reason
                .clone()
                .unwrap_or_else(|| format!("forbidden by policy rule {}", rule.id)),
        }),
        Effect::Permit => {
            if !approval_roles.is_empty() {
                Ok(RuleOutcome::DeferForApproval {
                    roles: approval_roles,
                })
            } else {
                Ok(RuleOutcome::Permit { obligations })
            }
        }
        Effect::Defer => {
            if approval_roles.is_empty() {
                return Err(DecisionError::UnsupportedPolicyConstruct(format!(
                    "defer rule {} requires approval roles",
                    rule.id
                )));
            }
            Ok(RuleOutcome::DeferForApproval {
                roles: approval_roles,
            })
        }
        Effect::Quarantine => Err(DecisionError::UnsupportedPolicyConstruct(format!(
            "rule {} uses quarantine effect which is not supported by DecisionPolicy lowering",
            rule.id
        ))),
    }
}

fn evidence_kind_label(kind: EvidenceKind) -> &'static str {
    match kind {
        EvidenceKind::PolicyHash => "policy_hash",
        EvidenceKind::DecisionTrace => "decision_trace",
        EvidenceKind::ApprovalRecord => "approval_record",
        EvidenceKind::Attestation => "attestation",
        EvidenceKind::Observation => "observation",
        EvidenceKind::Artifact => "artifact",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetCheck {
    pub charter_id: String,
    pub budget_id: String,
    pub window_bucket: i64,
    pub limit: u64,
    pub window_seconds: u64,
    pub increment: u64,
}

/// Computes the count/bytes budget checks required across a Charter and its ancestors.
pub fn required_budget_checks(
    charters: &[&CharterEnvelope],
    payload_bytes: u64,
    server_now_epoch: i64,
) -> Vec<BudgetCheck> {
    let mut checks = Vec::new();
    for charter in charters {
        for budget in &charter.draft.budgets {
            let window_seconds = budget.window_seconds.max(1);
            let window_bucket = server_now_epoch.div_euclid(window_seconds as i64);
            match &budget.limit {
                UnitValue::Count(limit) => checks.push(BudgetCheck {
                    charter_id: charter.draft.id.clone(),
                    budget_id: budget.id.clone(),
                    window_bucket,
                    limit: *limit,
                    window_seconds,
                    increment: 1,
                }),
                UnitValue::Bytes(limit) => checks.push(BudgetCheck {
                    charter_id: charter.draft.id.clone(),
                    budget_id: budget.id.clone(),
                    window_bucket,
                    limit: *limit,
                    window_seconds,
                    increment: payload_bytes,
                }),
                _ => {}
            }
        }
    }
    checks
}

/// Records consumed budget amounts in an in-memory usage map when a decision is permitted.
pub fn record_budget_usage(usage: &mut BTreeMap<(String, String, i64), u64>, checks: &[BudgetCheck]) {
    for check in checks {
        let entry = usage
            .entry((
                check.charter_id.clone(),
                check.budget_id.clone(),
                check.window_bucket,
            ))
            .or_insert(0);
        *entry = entry.saturating_add(check.increment);
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionRequest {
    pub request_id: String,
    pub principal_id: String,
    pub charter_id: String,
    pub action: String,
    pub resource: String,
    pub payload: Value,
    pub tool_schema_hash: String,
    pub nonce: String,
    pub idempotency_key: String,
    pub requested_at_epoch: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionEnvelope {
    pub schema_version: String,
    pub decision_id: String,
    pub request_id: String,
    pub principal_id: String,
    pub charter_id: String,
    pub action: String,
    pub resource: String,
    pub effect: DecisionEffect,
    pub reason_codes: Vec<String>,
    pub obligations: Vec<Obligation>,
    pub issued_at_epoch: i64,
    pub expires_at_epoch: i64,
    pub nonce: String,
    pub idempotency_key: String,
    pub policy_hash: String,
    pub charter_hash: String,
    pub tool_schema_hash: String,
    pub payload_sha256: String,
    pub signer_id: String,
    pub signature_scheme: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionCorrectnessProof {
    pub schema_version: String,
    pub decision_id: String,
    pub charter_verified: bool,
    pub policy_rule_id: Option<String>,
    pub effect_derived: bool,
    pub hashes_bound: bool,
    pub signature_valid: bool,
    pub limitations: Vec<String>,
    pub correct: bool,
}

#[derive(Debug, Clone)]
pub struct DecisionEngine {
    pub signer_id: String,
    signing_key: Vec<u8>,
    pub ttl_seconds: i64,
    pub max_clock_skew_seconds: i64,
    /// Constitution used to verify Charters, including the trusted authority keys.
    /// The default trusts no authority, so every Charter is refused until one is configured.
    constitution: ConstitutionAuthorityPolicy,
}

impl DecisionEngine {
    pub fn new(
        signer_id: impl Into<String>,
        signing_key: impl AsRef<[u8]>,
    ) -> Result<Self, DecisionError> {
        let key = signing_key.as_ref();
        if key.len() < 32 {
            return Err(DecisionError::Contract(
                "decision signing key must contain at least 32 bytes".into(),
            ));
        }
        Ok(Self {
            signer_id: signer_id.into(),
            signing_key: key.to_vec(),
            ttl_seconds: 60,
            max_clock_skew_seconds: DEFAULT_MAX_CLOCK_SKEW_SECONDS,
            constitution: ConstitutionAuthorityPolicy::default(),
        })
    }

    pub fn with_constitution(mut self, constitution: ConstitutionAuthorityPolicy) -> Self {
        self.constitution = constitution;
        self
    }

    pub fn with_ttl_seconds(mut self, ttl_seconds: i64) -> Result<Self, DecisionError> {
        if !(1..=MAX_DECISION_TTL_SECONDS).contains(&ttl_seconds) {
            return Err(DecisionError::Contract(format!(
                "decision ttl_seconds must be between 1 and {MAX_DECISION_TTL_SECONDS}"
            )));
        }
        self.ttl_seconds = ttl_seconds;
        Ok(self)
    }

    pub fn with_max_clock_skew_seconds(mut self, max_clock_skew_seconds: i64) -> Self {
        self.max_clock_skew_seconds = max_clock_skew_seconds.max(0);
        self
    }

    pub fn decide(
        &self,
        request: &DecisionRequest,
        charter: &CharterEnvelope,
        policy: &DecisionPolicy,
        server_now_epoch: i64,
    ) -> Result<(DecisionEnvelope, DecisionCorrectnessProof), DecisionError> {
        self.decide_with_context(
            request,
            charter,
            &[],
            policy,
            server_now_epoch,
            &BTreeMap::new(),
        )
    }

    pub fn decide_with_context(
        &self,
        request: &DecisionRequest,
        charter: &CharterEnvelope,
        ancestors: &[CharterEnvelope],
        policy: &DecisionPolicy,
        server_now_epoch: i64,
        budget_usage: &BTreeMap<(String, String, i64), u64>,
    ) -> Result<(DecisionEnvelope, DecisionCorrectnessProof), DecisionError> {
        validate_request(request)?;
        if !(1..=MAX_DECISION_TTL_SECONDS).contains(&self.ttl_seconds) {
            return Err(DecisionError::Contract(format!(
                "decision ttl_seconds must be between 1 and {MAX_DECISION_TTL_SECONDS}"
            )));
        }
        let skew = server_now_epoch.abs_diff(request.requested_at_epoch);
        let max_skew = self.max_clock_skew_seconds.max(0) as u64;
        if skew > max_skew {
            return Err(DecisionError::ClockSkew {
                server_now_epoch,
                requested_at_epoch: request.requested_at_epoch,
                max_skew_seconds: self.max_clock_skew_seconds,
            });
        }

        let charter_result = if ancestors.is_empty() && charter.draft.parent_charter_id.is_none() {
            verify_charter(charter, None, server_now_epoch, &self.constitution)
        } else {
            verify_charter_chain(charter, ancestors, server_now_epoch, &self.constitution)
        };

        let payload_bytes = serde_json::to_vec(&request.payload).map_err(serialization)?;
        let mut all_charters = Vec::with_capacity(1 + ancestors.len());
        all_charters.push(charter);
        all_charters.extend(ancestors.iter());

        let mut matched_rule = None;
        let (effect, reason_codes, obligations) = if !charter_result.verifiable {
            let effect = match charter_result.disposition {
                AuthorityDisposition::Quarantine => DecisionEffect::Quarantine,
                _ => DecisionEffect::Forbid,
            };
            (
                effect,
                charter_result
                    .issues
                    .iter()
                    .map(|issue| issue.code.clone())
                    .collect(),
                vec![],
            )
        } else if charter.draft.principal.id != request.principal_id
            || charter.draft.id != request.charter_id
        {
            (
                DecisionEffect::Forbid,
                vec!["AIPC-DECISION-IDENTITY-MISMATCH".into()],
                vec![],
            )
        } else if charter.draft.prohibitions.contains(&request.action) {
            (
                DecisionEffect::Forbid,
                vec!["AIPC-DECISION-CHARTER-PROHIBITION".into()],
                vec![],
            )
        } else if !charter.draft.capabilities.contains(&request.action) {
            (
                DecisionEffect::Forbid,
                vec!["AIPC-DECISION-CAPABILITY-ABSENT".into()],
                vec![],
            )
        } else if let Some(rule) = select_matching_rule(policy, &request.action, &request.resource) {
            matched_rule = Some(rule.id.clone());
            match &rule.outcome {
                RuleOutcome::Permit { obligations } => {
                    let checks = required_budget_checks(
                        &all_charters,
                        payload_bytes.len() as u64,
                        server_now_epoch,
                    );
                    if let Some(exceeded) = checks.iter().find(|check| {
                        let used = budget_usage
                            .get(&(
                                check.charter_id.clone(),
                                check.budget_id.clone(),
                                check.window_bucket,
                            ))
                            .copied()
                            .unwrap_or(0);
                        used.saturating_add(check.increment) > check.limit
                    }) {
                        (
                            DecisionEffect::RateLimited,
                            vec!["AIPC-DECISION-BUDGET-EXCEEDED".into()],
                            vec![Obligation::RateLimit {
                                limit: exceeded.limit,
                                window_seconds: exceeded.window_seconds,
                            }],
                        )
                    } else {
                        (
                            DecisionEffect::Permit,
                            vec!["AIPC-DECISION-RULE-PERMIT".into()],
                            obligations.clone(),
                        )
                    }
                }
                RuleOutcome::Forbid { .. } => (
                    DecisionEffect::Forbid,
                    vec!["AIPC-DECISION-RULE-FORBID".into()],
                    vec![],
                ),
                RuleOutcome::DeferForApproval { roles } => (
                    DecisionEffect::Defer,
                    vec!["AIPC-DECISION-APPROVAL-REQUIRED".into()],
                    vec![Obligation::Approval {
                        roles: roles.clone(),
                    }],
                ),
                RuleOutcome::Transform {
                    profile,
                    obligations,
                } => {
                    let checks = required_budget_checks(
                        &all_charters,
                        payload_bytes.len() as u64,
                        server_now_epoch,
                    );
                    if let Some(exceeded) = checks.iter().find(|check| {
                        let used = budget_usage
                            .get(&(
                                check.charter_id.clone(),
                                check.budget_id.clone(),
                                check.window_bucket,
                            ))
                            .copied()
                            .unwrap_or(0);
                        used.saturating_add(check.increment) > check.limit
                    }) {
                        (
                            DecisionEffect::RateLimited,
                            vec!["AIPC-DECISION-BUDGET-EXCEEDED".into()],
                            vec![Obligation::RateLimit {
                                limit: exceeded.limit,
                                window_seconds: exceeded.window_seconds,
                            }],
                        )
                    } else {
                        let mut obligations = obligations.clone();
                        obligations.push(Obligation::Transform {
                            profile: profile.clone(),
                        });
                        (
                            DecisionEffect::Transform,
                            vec!["AIPC-DECISION-TRANSFORM".into()],
                            obligations,
                        )
                    }
                }
                RuleOutcome::RateLimit {
                    limit,
                    window_seconds,
                } => (
                    DecisionEffect::RateLimited,
                    vec!["AIPC-DECISION-RATE-LIMIT".into()],
                    vec![Obligation::RateLimit {
                        limit: *limit,
                        window_seconds: *window_seconds,
                    }],
                ),
            }
        } else {
            (
                DecisionEffect::Forbid,
                vec!["AIPC-DECISION-NO-MATCHING-RULE".into()],
                vec![],
            )
        };
        let mut envelope = DecisionEnvelope {
            schema_version: DECISION_PROTOCOL_VERSION.into(),
            decision_id: format!("decision:{}", request.request_id),
            request_id: request.request_id.clone(),
            principal_id: request.principal_id.clone(),
            charter_id: request.charter_id.clone(),
            action: request.action.clone(),
            resource: request.resource.clone(),
            effect,
            reason_codes,
            obligations,
            issued_at_epoch: server_now_epoch,
            expires_at_epoch: server_now_epoch + self.ttl_seconds,
            nonce: request.nonce.clone(),
            idempotency_key: request.idempotency_key.clone(),
            policy_hash: policy.semantic_hash.clone(),
            charter_hash: charter.content_sha256.clone(),
            tool_schema_hash: request.tool_schema_hash.clone(),
            payload_sha256: sha256_digest(&payload_bytes),
            signer_id: self.signer_id.clone(),
            signature_scheme: "hmac-sha256-v1".into(),
            signature: String::new(),
        };
        envelope.signature = sign_envelope(&envelope, &self.signing_key)?;
        let signature_valid = verify_signature(&envelope, &self.signing_key)?;
        let correct = charter_result.verifiable && signature_valid && matched_rule.is_some()
            || matches!(effect, DecisionEffect::Forbid | DecisionEffect::Quarantine)
                && signature_valid;
        let proof = DecisionCorrectnessProof {
            schema_version: "aipc.decision-correctness-proof.v2".into(), decision_id: envelope.decision_id.clone(),
            charter_verified: charter_result.verifiable, policy_rule_id: matched_rule,
            effect_derived: true, hashes_bound: true, signature_valid,
            limitations: vec!["Decision correctness does not by itself prove that an external action was enforced.".into()], correct,
        };
        Ok((envelope, proof))
    }
}

fn select_matching_rule<'a>(
    policy: &'a DecisionPolicy,
    action: &str,
    resource: &str,
) -> Option<&'a DecisionRule> {
    let matching: Vec<&DecisionRule> = policy
        .rules
        .iter()
        .filter(|rule| {
            rule.action == action && (rule.resource == resource || rule.resource == "*")
        })
        .collect();
    if let Some(forbid_rule) = matching
        .iter()
        .copied()
        .find(|rule| matches!(rule.outcome, RuleOutcome::Forbid { .. }))
    {
        return Some(forbid_rule);
    }
    matching
        .iter()
        .copied()
        .find(|rule| rule.resource == resource)
        .or_else(|| matching.into_iter().next())
}

/// Computes a deterministic request fingerprint binding principal, charter, action, resource,
/// policy identity/hash, tool schema hash, and payload digest.
pub fn compute_request_fingerprint(
    request: &DecisionRequest,
    policy: &DecisionPolicy,
) -> Result<String, DecisionError> {
    let payload_bytes = serde_json::to_vec(&request.payload).map_err(serialization)?;
    let payload_sha256 = sha256_digest(&payload_bytes);
    let canonical = serde_json::json!({
        "principalId": request.principal_id,
        "charterId": request.charter_id,
        "action": request.action,
        "resource": request.resource,
        "policyId": policy.id,
        "policyHash": policy.semantic_hash,
        "toolSchemaHash": request.tool_schema_hash,
        "payloadSha256": payload_sha256,
    });
    let bytes = serde_json::to_vec(&canonical).map_err(serialization)?;
    Ok(format!("sha256:{}", sha256_digest(&bytes)))
}

/// Computes the canonical request fingerprint from an issued `DecisionEnvelope`.
pub fn envelope_request_fingerprint(envelope: &DecisionEnvelope) -> String {
    let canonical = serde_json::json!({
        "principalId": envelope.principal_id,
        "charterId": envelope.charter_id,
        "action": envelope.action,
        "resource": envelope.resource,
        "policyHash": envelope.policy_hash,
        "toolSchemaHash": envelope.tool_schema_hash,
        "payloadSha256": envelope.payload_sha256,
    });
    let bytes = serde_json::to_vec(&canonical).expect("envelope fingerprint JSON");
    format!("sha256:{}", sha256_digest(&bytes))
}

pub fn verify_signature(envelope: &DecisionEnvelope, key: &[u8]) -> Result<bool, DecisionError> {
    Ok(constant_time_eq(
        &sign_envelope(envelope, key)?,
        &envelope.signature,
    ))
}

fn sign_envelope(envelope: &DecisionEnvelope, key: &[u8]) -> Result<String, DecisionError> {
    let mut unsigned = envelope.clone();
    unsigned.signature.clear();
    let payload = serde_json::to_vec(&unsigned).map_err(serialization)?;
    Ok(hmac_sha256(key, &payload))
}

pub fn validate_for_enforcement(
    envelope: &DecisionEnvelope,
    key: &[u8],
    now_epoch: i64,
    expected_tool_schema_hash: &str,
    expected_payload: &Value,
) -> Result<(), DecisionError> {
    if envelope.schema_version != DECISION_PROTOCOL_VERSION {
        return Err(DecisionError::Contract(
            "unsupported decision protocol".into(),
        ));
    }
    if now_epoch >= envelope.expires_at_epoch {
        return Err(DecisionError::Expired);
    }
    if envelope.tool_schema_hash != expected_tool_schema_hash {
        return Err(DecisionError::ToolSchemaMismatch);
    }
    let payload = serde_json::to_vec(expected_payload).map_err(serialization)?;
    if envelope.payload_sha256 != sha256_digest(&payload) {
        return Err(DecisionError::PayloadMismatch);
    }
    if !verify_signature(envelope, key)? {
        return Err(DecisionError::InvalidSignature);
    }
    Ok(())
}

#[derive(Debug, Default)]
pub struct ReplayGuard {
    nonces: BTreeSet<String>,
    idempotency: BTreeMap<String, (String, String)>,
}

impl ReplayGuard {
    pub fn accept(&mut self, envelope: &DecisionEnvelope) -> Result<ReplayOutcome, DecisionError> {
        let fp = envelope_request_fingerprint(envelope);
        self.accept_with_fingerprint(envelope, &fp)
    }

    pub fn accept_with_fingerprint(
        &mut self,
        envelope: &DecisionEnvelope,
        request_fingerprint: &str,
    ) -> Result<ReplayOutcome, DecisionError> {
        if let Some((existing_id, existing_fp)) = self.idempotency.get(&envelope.idempotency_key) {
            if existing_id == &envelope.decision_id && existing_fp == request_fingerprint {
                return Ok(ReplayOutcome::IdempotentReplay);
            }
            return Err(DecisionError::IdempotencyConflict);
        }
        if !self.nonces.insert(envelope.nonce.clone()) {
            return Err(DecisionError::NonceReplay);
        }
        self.idempotency.insert(
            envelope.idempotency_key.clone(),
            (envelope.decision_id.clone(), request_fingerprint.to_owned()),
        );
        Ok(ReplayOutcome::Accepted)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayOutcome {
    Accepted,
    IdempotentReplay,
}

fn validate_request(request: &DecisionRequest) -> Result<(), DecisionError> {
    if request.request_id.is_empty()
        || request.nonce.is_empty()
        || request.idempotency_key.is_empty()
    {
        return Err(DecisionError::Contract(
            "request id, nonce, and idempotency key are required".into(),
        ));
    }
    if !request.tool_schema_hash.starts_with("sha256:") {
        return Err(DecisionError::Contract(
            "tool schema hash must be SHA-256 qualified".into(),
        ));
    }
    Ok(())
}

fn serialization(error: serde_json::Error) -> DecisionError {
    DecisionError::Serialization(error.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisionError {
    Contract(String),
    UnsupportedPolicyConstruct(String),
    ClockSkew {
        server_now_epoch: i64,
        requested_at_epoch: i64,
        max_skew_seconds: i64,
    },
    Serialization(String),
    InvalidSignature,
    Expired,
    ToolSchemaMismatch,
    PayloadMismatch,
    NonceReplay,
    IdempotencyConflict,
}

impl std::fmt::Display for DecisionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for DecisionError {}

#[cfg(test)]
mod tests {
    use super::*;
    use aipc_authority::{AuthoritySigner, AuthorityTrustStore, CharterDraft, PrincipalIdentity, PrincipalKind};

    fn signer() -> AuthoritySigner {
        AuthoritySigner::ecdsa_p384("test-authority-key", "issuer", &[7u8; 48]).unwrap()
    }
    fn signer_mldsa() -> AuthoritySigner {
        AuthoritySigner::ml_dsa_65("test-authority-key", "issuer", &[7u8; 32]).unwrap()
    }
    fn charter() -> CharterEnvelope {
        let mut c = CharterEnvelope::issue_signed(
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
                purpose: Some("Read records".into()),
                capabilities: vec!["read".into(), "draft".into()],
                prohibitions: vec!["delete".into()],
                budgets: vec![],
                parent_charter_id: None,
                delegated_by: None,
                issued_at_epoch: 100,
                expires_at_epoch: 1000,
            },
            &signer(),
        )
        .unwrap();
        c.add_signature(&signer_mldsa()).unwrap();
        c
    }
    fn request(action: &str) -> DecisionRequest {
        DecisionRequest {
            request_id: format!("r-{action}"),
            principal_id: "agent".into(),
            charter_id: "c".into(),
            action: action.into(),
            resource: "record".into(),
            payload: serde_json::json!({"value":"secret"}),
            tool_schema_hash: format!("sha256:{}", "a".repeat(64)),
            nonce: format!("n-{action}"),
            idempotency_key: format!("i-{action}"),
            requested_at_epoch: 500,
        }
    }
    fn policy(outcome: RuleOutcome, action: &str) -> DecisionPolicy {
        DecisionPolicy {
            id: "p".into(),
            semantic_hash: format!("sha256:{}", "b".repeat(64)),
            rules: vec![DecisionRule {
                id: "rule".into(),
                action: action.into(),
                resource: "record".into(),
                outcome,
            }],
        }
    }
    fn engine() -> DecisionEngine {
        DecisionEngine::new("node", b"01234567890123456789012345678901")
            .unwrap()
            .with_constitution(ConstitutionAuthorityPolicy {
                trusted_authorities: AuthorityTrustStore::default()
                    .with_key(signer().trusted_key())
                    .with_key(signer_mldsa().trusted_key()),
                ..ConstitutionAuthorityPolicy::default()
            })
    }

    #[test]
    fn forged_charter_with_recomputed_hash_is_forbidden() {
        let mut forged = charter();
        forged.draft.capabilities.push("delete_everything".into());
        forged.draft.prohibitions.clear();
        forged.content_sha256 = aipc_authority::charter_content_digest(&forged.draft).unwrap();
        forged.attestation.payload_sha256 = forged.content_sha256.clone();
        let (decision, proof) = engine()
            .decide(&request("delete_everything"), &forged, &policy(RuleOutcome::Permit { obligations: vec![] }, "delete_everything"), 500)
            .unwrap();
        assert_eq!(decision.effect, DecisionEffect::Forbid);
        assert!(decision.reason_codes.iter().any(|code| code == "AIPC-AUTH-SIGNATURE"));
        assert!(!proof.charter_verified);
    }

    #[test]
    fn engine_without_trusted_authority_refuses_every_charter() {
        let (decision, _) = DecisionEngine::new("node", b"01234567890123456789012345678901")
            .unwrap()
            .decide(&request("read"), &charter(), &policy(RuleOutcome::Permit { obligations: vec![] }, "read"), 500)
            .unwrap();
        assert_eq!(decision.effect, DecisionEffect::Forbid);
    }

    #[test]
    fn permit_is_derived_and_signed() {
        let (decision, proof) = engine()
            .decide(
                &request("read"),
                &charter(),
                &policy(
                    RuleOutcome::Permit {
                        obligations: vec![Obligation::Audit {
                            level: "full".into(),
                        }],
                    },
                    "read",
                ),
                500,
            )
            .unwrap();
        assert_eq!(decision.effect, DecisionEffect::Permit);
        assert!(proof.correct && proof.signature_valid);
    }
    #[test]
    fn charter_prohibition_overrides_permit_rule() {
        let (decision, proof) = engine()
            .decide(
                &request("delete"),
                &charter(),
                &policy(
                    RuleOutcome::Permit {
                        obligations: vec![],
                    },
                    "delete",
                ),
                500,
            )
            .unwrap();
        assert_eq!(decision.effect, DecisionEffect::Forbid);
        assert!(proof.correct);
    }
    #[test]
    fn signature_binds_payload_and_tool_schema() {
        let (decision, _) = engine()
            .decide(
                &request("read"),
                &charter(),
                &policy(
                    RuleOutcome::Permit {
                        obligations: vec![],
                    },
                    "read",
                ),
                500,
            )
            .unwrap();
        assert!(
            validate_for_enforcement(
                &decision,
                b"01234567890123456789012345678901",
                500,
                &decision.tool_schema_hash,
                &serde_json::json!({"value":"secret"})
            )
            .is_ok()
        );
        assert_eq!(
            validate_for_enforcement(
                &decision,
                b"01234567890123456789012345678901",
                500,
                "sha256:wrong",
                &serde_json::json!({"value":"secret"})
            ),
            Err(DecisionError::ToolSchemaMismatch)
        );
    }
    #[test]
    fn nonce_replay_and_idempotency_are_distinct() {
        let (decision, _) = engine()
            .decide(
                &request("read"),
                &charter(),
                &policy(
                    RuleOutcome::Permit {
                        obligations: vec![],
                    },
                    "read",
                ),
                500,
            )
            .unwrap();
        let mut guard = ReplayGuard::default();
        assert_eq!(guard.accept(&decision), Ok(ReplayOutcome::Accepted));
        assert_eq!(guard.accept(&decision), Ok(ReplayOutcome::IdempotentReplay));
        let mut conflict = decision.clone();
        conflict.decision_id = "other".into();
        assert_eq!(
            guard.accept(&conflict),
            Err(DecisionError::IdempotencyConflict)
        );
        let mut different_payload = decision.clone();
        different_payload.payload_sha256 = "f".repeat(64);
        assert_eq!(
            guard.accept(&different_payload),
            Err(DecisionError::IdempotencyConflict)
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231_vector() {
        assert_eq!(
            hmac_sha256(&[0x0b; 20], b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn expired_or_tampered_decision_is_rejected() {
        let payload = serde_json::json!({"value":"secret"});
        let (mut decision, _) = engine()
            .decide(
                &request("read"),
                &charter(),
                &policy(
                    RuleOutcome::Permit {
                        obligations: vec![],
                    },
                    "read",
                ),
                500,
            )
            .unwrap();
        assert_eq!(
            validate_for_enforcement(
                &decision,
                b"01234567890123456789012345678901",
                decision.expires_at_epoch,
                &decision.tool_schema_hash,
                &payload,
            ),
            Err(DecisionError::Expired)
        );
        let replacement = if decision.signature.starts_with('f') {
            "e"
        } else {
            "f"
        };
        decision.signature.replace_range(0..1, replacement);
        assert_eq!(
            validate_for_enforcement(
                &decision,
                b"01234567890123456789012345678901",
                500,
                &decision.tool_schema_hash,
                &payload,
            ),
            Err(DecisionError::InvalidSignature)
        );
    }

    #[test]
    fn compiled_aipl_lowers_to_decision_policy_and_fails_closed_on_unsupported() {
        let aipl_source = r#"
policy runtime_guard {
  default = forbid
  rule allow_read {
    effect = permit
    require = audit("full") max_risk("low")
    target {
      actions = ["read"]
      resources = ["record"]
    }
  }
  rule deny_draft {
    effect = forbid
    reason = "draft disabled"
    target {
      actions = ["draft"]
      resources = ["record"]
    }
  }
}
"#;
        let ir = aipl_compiler::compile_to_governance_ir("guard.aipl", aipl_source).unwrap();
        let lowered = DecisionPolicy::from_governance_ir(&ir).unwrap();
        assert_eq!(lowered.len(), 1);
        let policy = &lowered[0];
        assert_eq!(policy.semantic_hash, ir.semantic_hash());

        let (permit_decision, permit_proof) = engine()
            .decide(&request("read"), &charter(), policy, 500)
            .unwrap();
        assert_eq!(permit_decision.effect, DecisionEffect::Permit);
        assert!(permit_proof.correct);
        assert!(permit_decision
            .obligations
            .iter()
            .any(|o| matches!(o, Obligation::Audit { level } if level == "full")));
        assert!(permit_decision
            .obligations
            .iter()
            .any(|o| matches!(o, Obligation::Audit { level } if level == "max_risk:low")));

        let (forbid_decision, forbid_proof) = engine()
            .decide(&request("draft"), &charter(), policy, 500)
            .unwrap();
        assert_eq!(forbid_decision.effect, DecisionEffect::Forbid);
        assert!(forbid_proof.correct);

        let unsupported_condition = r#"
policy conditional {
  default = forbid
  rule conditional_read {
    effect = permit
    when = eq(request.action, "read")
    target {
      actions = ["read"]
      resources = ["record"]
    }
  }
}
"#;
        let bad_ir = aipl_compiler::compile_to_governance_ir("cond.aipl", unsupported_condition).unwrap();
        assert!(matches!(
            DecisionPolicy::from_governance_ir(&bad_ir),
            Err(DecisionError::UnsupportedPolicyConstruct(_))
        ));

        let unsupported_effect = r#"
policy quarantine_policy {
  default = forbid
  rule q_read {
    effect = quarantine
    target {
      actions = ["read"]
      resources = ["record"]
    }
  }
}
"#;
        let q_ir = aipl_compiler::compile_to_governance_ir("q.aipl", unsupported_effect).unwrap();
        assert!(matches!(
            DecisionPolicy::from_governance_ir(&q_ir),
            Err(DecisionError::UnsupportedPolicyConstruct(_))
        ));
    }

    #[test]
    fn server_clock_rejects_excessive_skew_and_caps_ttl() {
        let mut skewed = request("read");
        skewed.requested_at_epoch = 500 + 358 * 86_400;
        let err = engine()
            .decide(
                &skewed,
                &charter(),
                &policy(RuleOutcome::Permit { obligations: vec![] }, "read"),
                500,
            )
            .unwrap_err();
        assert!(matches!(err, DecisionError::ClockSkew { .. }));

        assert!(engine().with_ttl_seconds(301).is_err());

        let max_ttl_engine = engine().with_ttl_seconds(300).unwrap();
        let (decision, _) = max_ttl_engine
            .decide(
                &request("read"),
                &charter(),
                &policy(RuleOutcome::Permit { obligations: vec![] }, "read"),
                500,
            )
            .unwrap();
        assert_eq!(decision.issued_at_epoch, 500);
        assert_eq!(decision.expires_at_epoch, 800);
        assert!(decision.expires_at_epoch <= 500 + MAX_DECISION_TTL_SECONDS);
    }

    #[test]
    fn charter_count_budget_blocks_third_call() {
        let mut budgeted_charter = charter();
        budgeted_charter.draft.budgets.push(aipc_authority::AuthorityBudget {
            id: "read-calls".into(),
            limit: UnitValue::Count(2),
            window_seconds: 60,
        });
        budgeted_charter.content_sha256 =
            aipc_authority::charter_content_digest(&budgeted_charter.draft).unwrap();
        budgeted_charter.attestation.payload_sha256 = budgeted_charter.content_sha256.clone();
        budgeted_charter.add_signature(&signer()).unwrap();
        budgeted_charter.add_signature(&signer_mldsa()).unwrap();

        let pol = policy(RuleOutcome::Permit { obligations: vec![] }, "read");
        let eng = engine();
        let mut usage = BTreeMap::new();
        let charters = [&budgeted_charter];

        for i in 1..=2 {
            let mut req = request("read");
            req.request_id = format!("req-{i}");
            req.nonce = format!("nonce-{i}");
            req.idempotency_key = format!("idem-{i}");
            let (dec, _) = eng
                .decide_with_context(&req, &budgeted_charter, &[], &pol, 500, &usage)
                .unwrap();
            assert_eq!(dec.effect, DecisionEffect::Permit);
            let checks = required_budget_checks(&charters, 10, 500);
            record_budget_usage(&mut usage, &checks);
        }

        let mut req3 = request("read");
        req3.request_id = "req-3".into();
        req3.nonce = "nonce-3".into();
        req3.idempotency_key = "idem-3".into();
        let (dec3, _) = eng
            .decide_with_context(&req3, &budgeted_charter, &[], &pol, 500, &usage)
            .unwrap();
        assert_eq!(dec3.effect, DecisionEffect::RateLimited);
        assert!(dec3
            .reason_codes
            .iter()
            .any(|code| code == "AIPC-DECISION-BUDGET-EXCEEDED"));
    }
}
