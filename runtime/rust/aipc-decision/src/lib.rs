pub mod analysis;

use std::collections::{BTreeMap, BTreeSet};

pub mod eval;

use aipc_authority::{
    ALG_ECDSA_P384_SHA384, ALG_ML_DSA_65, AuthorityDisposition, AuthoritySigner,
    AuthorityTrustStore, CharterEnvelope, CharterSignature, ConstitutionAuthorityPolicy,
    verify_charter, verify_charter_chain, verify_detached_signatures,
};
use aipc_crypto::{canonical_json, canonical_sha256, constant_time_eq, hmac_sha256, sha256_digest};
use aipl_ir::{Declaration, GovernanceIr};
use aipl_types::pattern::{any_match, glob_match};

pub mod scenario;
use aipl_types::{
    ConditionExpression, Effect, EvidenceKind, Policy as AiplPolicy, Requirement, UnitValue,
};
use eval::{EvalContext, evaluate_condition};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DECISION_PROTOCOL_VERSION: &str = "aipc.decision.v2";
pub const MAX_DECISION_TTL_SECONDS: i64 = 300;
/// v2 scheme: HMAC-SHA256 under a key shared by issuer and verifier. Whoever can verify
/// can also forge; kept for v2 deployments and for verifying their envelopes.
pub const SIGNATURE_SCHEME_HMAC: &str = "hmac-sha256-jcs-v2";
/// v3 scheme: ECDSA P-384 and ML-DSA-65 signatures, both required, over the envelope
/// digest. Verifiers hold public keys only.
pub const SIGNATURE_SCHEME_HYBRID: &str = "hybrid-ecdsa-p384-ml-dsa-65-v2";
pub const DECISION_SIGNATURE_DOMAIN: &str = "aipc.decision-signature.v1";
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
    Quarantine {
        reason: String,
    },
}

impl RuleOutcome {
    /// Restrictive outcomes apply when their condition cannot be evaluated (fail closed);
    /// enabling outcomes do not.
    pub fn is_restrictive(&self) -> bool {
        matches!(
            self,
            Self::Forbid { .. } | Self::Quarantine { .. } | Self::DeferForApproval { .. }
        )
    }

    /// Combining precedence: the highest rank among applicable rules wins (deny overrides).
    fn rank(&self) -> u8 {
        match self {
            Self::Forbid { .. } => 6,
            Self::Quarantine { .. } => 5,
            Self::DeferForApproval { .. } => 4,
            Self::RateLimit { .. } => 3,
            Self::Transform { .. } => 2,
            Self::Permit { .. } => 1,
        }
    }
}

/// The authority layer a rule came from. Informational: deny-overrides combining already
/// makes a constitutional `forbid` impossible to neutralize from a lower layer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleLayer {
    Constitution,
    Charter,
    #[default]
    Policy,
}

fn is_default_layer(layer: &RuleLayer) -> bool {
    *layer == RuleLayer::Policy
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionRule {
    pub id: String,
    /// Action pattern; `*` matches any run of characters.
    pub action: String,
    /// Resource pattern; `*` matches any run of characters.
    pub resource: String,
    pub outcome: RuleOutcome,
    /// Optional AIPL condition. Evaluation errors make restrictive rules apply and enabling
    /// rules not apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<ConditionExpression>,
    #[serde(default, skip_serializing_if = "is_default_layer")]
    pub layer: RuleLayer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionPolicy {
    pub id: String,
    pub semantic_hash: String,
    pub rules: Vec<DecisionRule>,
    /// Declared data classes. For a resource they match, `resource.classification` is
    /// the declared value, whatever the enforcement point asserted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data_classes: Vec<aipl_types::DataClass>,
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
            let layer = if rule.tags.iter().any(|tag| tag == "constitution") {
                RuleLayer::Constitution
            } else if rule.tags.iter().any(|tag| tag == "charter") {
                RuleLayer::Charter
            } else {
                RuleLayer::Policy
            };
            if let Some(condition) = &rule.condition {
                validate_condition_shape(condition, 0).map_err(|detail| {
                    DecisionError::UnsupportedPolicyConstruct(format!("rule {}: {detail}", rule.id))
                })?;
            }
            if rule.target.actions.is_empty() || rule.target.resources.is_empty() {
                return Err(DecisionError::UnsupportedPolicyConstruct(format!(
                    "rule {} must declare non-empty target actions and resources",
                    rule.id
                )));
            }
            let outcome = lower_rule_outcome(rule)?;
            // v2 lowered `max_risk(level)` to an audit label and never checked it, so a
            // critical-risk request passed a `max_risk("medium")` rule. It is a precondition
            // of enabling rules: the rule applies only when context.risk_level <= level.
            let mut effective_condition = rule.condition.clone();
            if !outcome.is_restrictive() || matches!(outcome, RuleOutcome::DeferForApproval { .. })
            {
                for requirement in &rule.requirements {
                    if let Requirement::MaximumRisk { level } = requirement {
                        let bound = ConditionExpression::Comparison {
                            operator: aipl_types::ComparisonOperator::Lte,
                            left: aipl_types::ValueExpression::Reference {
                                path: vec!["context".into(), "risk_level".into()],
                            },
                            right: aipl_types::ValueExpression::String {
                                value: level.clone(),
                            },
                        };
                        effective_condition = Some(match effective_condition.take() {
                            None => bound,
                            Some(existing) => ConditionExpression::All {
                                operands: vec![existing, bound],
                            },
                        });
                    }
                }
            }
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
                    condition: effective_condition.clone(),
                    layer,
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
        for class in &policy.data_classes {
            if !aipl_types::DATA_CLASSIFICATIONS.contains(&class.classification.as_str()) {
                return Err(DecisionError::UnsupportedPolicyConstruct(format!(
                    "data class {} has unknown classification {}",
                    class.pattern, class.classification
                )));
            }
        }
        Ok(Self {
            id: policy.id.clone(),
            semantic_hash: ir_semantic_hash.to_owned(),
            rules,
            data_classes: policy.data_classes.clone(),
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
        let mut canonical = serde_json::json!({
            "id": self.id,
            "rules": sorted_rules,
        });
        // Only present when declared, so policies without an inventory keep their hash.
        if !self.data_classes.is_empty() {
            let mut classes = self.data_classes.clone();
            classes.sort_by(|a, b| {
                (&a.pattern, &a.classification).cmp(&(&b.pattern, &b.classification))
            });
            canonical["dataClasses"] = serde_json::json!(classes);
        }
        canonical_sha256(&canonical)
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
        Effect::Quarantine => Ok(RuleOutcome::Quarantine {
            reason: rule
                .reason
                .clone()
                .unwrap_or_else(|| format!("quarantined by policy rule {}", rule.id)),
        }),
    }
}

/// Static checks on a condition before it is accepted into a runtime policy: bounded depth,
/// references rooted in a known namespace, numeric literals that parse.
fn validate_condition_shape(condition: &ConditionExpression, depth: usize) -> Result<(), String> {
    use aipl_types::ValueExpression;
    fn value(expr: &ValueExpression, depth: usize) -> Result<(), String> {
        if depth > eval::MAX_CONDITION_DEPTH {
            return Err("condition nesting is too deep".into());
        }
        match expr {
            ValueExpression::Reference { path } => {
                let root = path.first().map(String::as_str).unwrap_or_default();
                let known = matches!(
                    root,
                    "principal" | "actor" | "resource" | "data" | "context" | "payload"
                ) || (root == "action" && path.len() == 1);
                if !known || path.iter().any(|segment| segment.is_empty()) {
                    return Err(format!("unknown reference {}", path.join(".")));
                }
                if matches!(
                    root,
                    "principal" | "actor" | "resource" | "data" | "context" | "payload"
                ) && path.len() < 2
                {
                    return Err(format!("reference {root} must name an attribute"));
                }
                Ok(())
            }
            ValueExpression::Number { value } => {
                if value.parse::<f64>().is_ok_and(f64::is_finite) {
                    Ok(())
                } else {
                    Err(format!("invalid number literal {value}"))
                }
            }
            ValueExpression::Array { items } => {
                items.iter().try_for_each(|item| value(item, depth + 1))
            }
            ValueExpression::String { .. } | ValueExpression::Boolean { .. } => Ok(()),
        }
    }
    if depth > eval::MAX_CONDITION_DEPTH {
        return Err("condition nesting is too deep".into());
    }
    match condition {
        ConditionExpression::All { operands } | ConditionExpression::Any { operands } => {
            if operands.is_empty() {
                return Err("all()/any() need at least one operand".into());
            }
            operands
                .iter()
                .try_for_each(|item| validate_condition_shape(item, depth + 1))
        }
        ConditionExpression::Not { operand } => validate_condition_shape(operand, depth + 1),
        ConditionExpression::Comparison { left, right, .. } => {
            value(left, depth + 1)?;
            value(right, depth + 1)
        }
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
pub fn record_budget_usage(
    usage: &mut BTreeMap<(String, String, i64), u64>,
    checks: &[BudgetCheck],
) {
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
    /// Request context asserted by the enforcement point (`context.*` in AIPL conditions).
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub context: Value,
    /// Resource attributes asserted by the enforcement point (`resource.*`).
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub resource_attributes: Value,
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
    /// SHA-256 over the canonical JSON of the asserted context and resource attributes.
    /// Empty when the request carried neither (keeps v2 envelopes byte-identical).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub context_sha256: String,
    /// Rules that applied to this decision, for explanation and audit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_rule_ids: Vec<String>,
    pub signer_id: String,
    pub signature_scheme: String,
    /// `hmac-sha256-jcs-v2`: the MAC. Hybrid scheme: the SHA-256 digest that `signatures` cover.
    pub signature: String,
    /// Asymmetric signatures of the hybrid scheme; absent in `hmac-sha256-jcs-v2` envelopes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<CharterSignature>,
}

/// Private side of decision signing.
#[derive(Debug, Clone)]
enum DecisionSigner {
    Hmac(Vec<u8>),
    Hybrid(std::sync::Arc<Vec<AuthoritySigner>>),
}

/// What a verifier needs to check a decision envelope. A verifier accepts exactly one
/// scheme, so an attacker cannot downgrade a hybrid deployment to the shared-key MAC.
#[derive(Debug, Clone)]
pub enum DecisionVerifier {
    /// Shared key of the v2 `hmac-sha256-jcs-v2` scheme.
    Hmac(Vec<u8>),
    /// Public keys trusted to sign decisions, keyed by `signerId` as issuer.
    Hybrid(AuthorityTrustStore),
}

impl DecisionVerifier {
    pub fn hmac(key: impl AsRef<[u8]>) -> Result<Self, DecisionError> {
        let key = key.as_ref();
        if key.len() < 32 {
            return Err(DecisionError::Contract(
                "decision verification key must contain at least 32 bytes".into(),
            ));
        }
        Ok(Self::Hmac(key.to_vec()))
    }

    /// Verifier for the hybrid scheme. Both algorithms are always required, whatever the
    /// trust store says, so stripping one signature fails closed.
    pub fn hybrid(mut trust: AuthorityTrustStore) -> Result<Self, DecisionError> {
        if trust.keys.is_empty() {
            return Err(DecisionError::Contract(
                "decision trust store declares no keys".into(),
            ));
        }
        trust.required_algs = vec![ALG_ECDSA_P384_SHA384.into(), ALG_ML_DSA_65.into()];
        Ok(Self::Hybrid(trust))
    }

    pub fn verify(&self, envelope: &DecisionEnvelope) -> Result<bool, DecisionError> {
        match self {
            Self::Hmac(key) => {
                if envelope.signature_scheme != SIGNATURE_SCHEME_HMAC
                    || !envelope.signatures.is_empty()
                {
                    return Ok(false);
                }
                Ok(constant_time_eq(
                    &hmac_envelope(envelope, key)?,
                    &envelope.signature,
                ))
            }
            Self::Hybrid(trust) => {
                if envelope.signature_scheme != SIGNATURE_SCHEME_HYBRID
                    || envelope.signature != envelope_digest(envelope)?
                {
                    return Ok(false);
                }
                Ok(verify_detached_signatures(
                    "Decision",
                    DECISION_SIGNATURE_DOMAIN,
                    &envelope.schema_version,
                    &envelope.signer_id,
                    &envelope.signature,
                    &envelope.signatures,
                    trust,
                )
                .is_ok())
            }
        }
    }
}

/// What the engine observed about a decision it has just issued: whether the Charter
/// verified, which rule matched, whether its own signature verifies.
///
/// This is a self-check, computed by the code it describes. It catches an engine that
/// contradicts itself (for example a permit with no verifiable Charter); it is not a proof
/// and not an independent verification. Independent checks are the decision signature,
/// verifiable by anyone holding the public keys, and the evidence plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionSelfCheck {
    pub schema_version: String,
    pub decision_id: String,
    pub charter_verified: bool,
    pub policy_rule_id: Option<String>,
    pub signature_valid: bool,
    pub limitations: Vec<String>,
    pub consistent: bool,
}

#[derive(Debug, Clone)]
pub struct DecisionEngine {
    pub signer_id: String,
    signer: DecisionSigner,
    verifier: DecisionVerifier,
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
            signer: DecisionSigner::Hmac(key.to_vec()),
            verifier: DecisionVerifier::Hmac(key.to_vec()),
            ttl_seconds: 60,
            max_clock_skew_seconds: DEFAULT_MAX_CLOCK_SKEW_SECONDS,
            constitution: ConstitutionAuthorityPolicy::default(),
        })
    }

    /// Engine that signs decisions with the hybrid asymmetric scheme. `signers` must hold
    /// an ECDSA P-384 and an ML-DSA-65 key whose issuer is `signer_id`.
    pub fn with_hybrid_signers(
        signer_id: impl Into<String>,
        signers: Vec<AuthoritySigner>,
    ) -> Result<Self, DecisionError> {
        let signer_id = signer_id.into();
        for alg in [ALG_ECDSA_P384_SHA384, ALG_ML_DSA_65] {
            if !signers.iter().any(|signer| signer.alg() == alg) {
                return Err(DecisionError::Contract(format!(
                    "hybrid decision signing requires a {alg} key"
                )));
            }
        }
        if let Some(foreign) = signers.iter().find(|s| s.issuer_id() != signer_id) {
            return Err(DecisionError::Contract(format!(
                "decision signing key {} belongs to {}, not to signer {signer_id}",
                foreign.key_id(),
                foreign.issuer_id()
            )));
        }
        let trust = AuthorityTrustStore::default()
            .with_keys(signers.iter().map(AuthoritySigner::trusted_key));
        Ok(Self {
            signer_id,
            signer: DecisionSigner::Hybrid(std::sync::Arc::new(signers)),
            verifier: DecisionVerifier::hybrid(trust)?,
            ttl_seconds: 60,
            max_clock_skew_seconds: DEFAULT_MAX_CLOCK_SKEW_SECONDS,
            constitution: ConstitutionAuthorityPolicy::default(),
        })
    }

    /// Public material a third party needs to verify this engine's decisions.
    pub fn verifier(&self) -> &DecisionVerifier {
        &self.verifier
    }

    /// Also accepts decisions signed with these public keys, without being able to sign with
    /// them. This is what keeps decisions issued before a key rotation verifiable: the engine
    /// signs with the new key and still recognises the previous ones. Only keys of this
    /// signer are taken; the number added is returned with the engine.
    pub fn with_previous_keys(
        mut self,
        keys: impl IntoIterator<Item = aipc_authority::TrustedAuthorityKey>,
    ) -> Result<(Self, usize), DecisionError> {
        let DecisionVerifier::Hybrid(trust) = &mut self.verifier else {
            return Err(DecisionError::Contract(
                "previous decision keys require the hybrid signature scheme".into(),
            ));
        };
        let mut added = 0;
        for key in keys {
            if key.issuer_id != self.signer_id {
                continue;
            }
            if let Some(known) = trust
                .keys
                .iter()
                .find(|known| known.key_id == key.key_id && known.alg == key.alg)
            {
                if known.public_key != key.public_key {
                    return Err(DecisionError::Contract(format!(
                        "decision key id {} ({}) is declared with two different public keys",
                        key.key_id, key.alg
                    )));
                }
                continue;
            }
            trust.keys.push(key);
            added += 1;
        }
        Ok((self, added))
    }

    /// Key ids this engine signs with (empty for the shared-key scheme).
    pub fn signing_key_ids(&self) -> Vec<String> {
        match &self.signer {
            DecisionSigner::Hmac(_) => Vec::new(),
            DecisionSigner::Hybrid(signers) => {
                let mut ids: Vec<String> = signers.iter().map(|s| s.key_id().to_owned()).collect();
                ids.dedup();
                ids
            }
        }
    }

    fn sign(&self, envelope: &mut DecisionEnvelope) -> Result<(), DecisionError> {
        envelope.signature.clear();
        envelope.signatures.clear();
        match &self.signer {
            DecisionSigner::Hmac(key) => {
                envelope.signature_scheme = SIGNATURE_SCHEME_HMAC.into();
                envelope.signature = hmac_envelope(envelope, key)?;
            }
            DecisionSigner::Hybrid(signers) => {
                envelope.signature_scheme = SIGNATURE_SCHEME_HYBRID.into();
                let digest = envelope_digest(envelope)?;
                for signer in signers.iter() {
                    envelope.signatures.push(
                        signer
                            .sign_detached(
                                DECISION_SIGNATURE_DOMAIN,
                                &envelope.schema_version,
                                &digest,
                            )
                            .map_err(|error| DecisionError::Contract(error.to_string()))?,
                    );
                }
                envelope.signature = digest;
            }
        }
        Ok(())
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
    ) -> Result<(DecisionEnvelope, DecisionSelfCheck), DecisionError> {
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
    ) -> Result<(DecisionEnvelope, DecisionSelfCheck), DecisionError> {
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

        let payload_bytes = canonical_json(&request.payload).into_bytes();
        let mut all_charters = Vec::with_capacity(1 + ancestors.len());
        all_charters.push(charter);
        all_charters.extend(ancestors.iter());

        let mut matched_rules: Vec<String> = Vec::new();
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
        } else {
            let principal_attributes = Value::Object(
                charter
                    .draft
                    .attributes
                    .iter()
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect(),
            );
            let ctx = EvalContext {
                action: &request.action,
                principal_id: &request.principal_id,
                principal: &principal_attributes,
                resource_id: &request.resource,
                resource: &request.resource_attributes,
                context: &request.context,
                payload: &request.payload,
            };
            let mut prohibitions: Vec<&str> = charter
                .draft
                .prohibitions
                .iter()
                .map(String::as_str)
                .collect();
            for ancestor in ancestors {
                prohibitions.extend(ancestor.draft.prohibitions.iter().map(String::as_str));
            }
            let capabilities: Vec<&str> = charter
                .draft
                .capabilities
                .iter()
                .map(String::as_str)
                .collect();
            let verdict = authorize(&capabilities, &prohibitions, policy, &ctx);
            matched_rules = verdict.matched_rule_ids;
            let mut reason_codes = verdict.reason_codes;
            let mut obligations = verdict.obligations;
            let mut effect = verdict.effect;
            if matches!(effect, DecisionEffect::Permit | DecisionEffect::Transform) {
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
                    reason_codes.insert(0, "AIPC-DECISION-BUDGET-EXCEEDED".into());
                    effect = DecisionEffect::RateLimited;
                    obligations = vec![Obligation::RateLimit {
                        limit: exceeded.limit,
                        window_seconds: exceeded.window_seconds,
                    }];
                }
            }
            (effect, reason_codes, obligations)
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
            context_sha256: context_digest(request)?,
            matched_rule_ids: matched_rules.clone(),
            signer_id: self.signer_id.clone(),
            signature_scheme: String::new(),
            signature: String::new(),
            signatures: Vec::new(),
        };
        self.sign(&mut envelope)?;
        let signature_valid = self.verifier.verify(&envelope)?;
        let matched_rule = matched_rules.first().cloned();
        let consistent = charter_result.verifiable && signature_valid && matched_rule.is_some()
            || matches!(effect, DecisionEffect::Forbid | DecisionEffect::Quarantine)
                && signature_valid;
        let proof = DecisionSelfCheck {
            schema_version: "aipc.decision-self-check.v3".into(), decision_id: envelope.decision_id.clone(),
            charter_verified: charter_result.verifiable, policy_rule_id: matched_rule,
            signature_valid,
            limitations: vec!["A self-check of the engine on its own output: it is not an independent verification and says nothing about whether an external action was enforced.".into()], consistent,
        };
        Ok((envelope, proof))
    }
}

/// Authorization verdict before budgets: the part of a decision that depends only on the
/// Charter's (pattern) capabilities and prohibitions, the policy and the request attributes.
/// Shared verbatim by the decision engine and by in-language `scenario` tests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Verdict {
    pub effect: DecisionEffect,
    pub reason_codes: Vec<String>,
    pub obligations: Vec<Obligation>,
    pub matched_rule_ids: Vec<String>,
}

pub fn authorize(
    capabilities: &[&str],
    prohibitions: &[&str],
    policy: &DecisionPolicy,
    ctx: &EvalContext<'_>,
) -> Verdict {
    let verdict = |effect, code: &str| Verdict {
        effect,
        reason_codes: vec![code.to_owned()],
        obligations: Vec::new(),
        matched_rule_ids: Vec::new(),
    };
    if any_match(prohibitions, ctx.action) {
        return verdict(DecisionEffect::Forbid, "AIPC-DECISION-CHARTER-PROHIBITION");
    }
    if !any_match(capabilities, ctx.action) {
        return verdict(DecisionEffect::Forbid, "AIPC-DECISION-CAPABILITY-ABSENT");
    }
    let evaluation = evaluate_policy(policy, ctx);
    let mut reason_codes = evaluation.reason_codes;
    let (effect, code, obligations) = match evaluation.outcome {
        Some(RuleOutcome::Permit { obligations }) => (
            DecisionEffect::Permit,
            "AIPC-DECISION-RULE-PERMIT",
            obligations,
        ),
        Some(RuleOutcome::Transform {
            profile,
            mut obligations,
        }) => {
            obligations.push(Obligation::Transform { profile });
            (
                DecisionEffect::Transform,
                "AIPC-DECISION-TRANSFORM",
                obligations,
            )
        }
        Some(RuleOutcome::Forbid { .. }) => {
            (DecisionEffect::Forbid, "AIPC-DECISION-RULE-FORBID", vec![])
        }
        Some(RuleOutcome::Quarantine { .. }) => (
            DecisionEffect::Quarantine,
            "AIPC-DECISION-RULE-QUARANTINE",
            vec![],
        ),
        Some(RuleOutcome::DeferForApproval { roles }) => (
            DecisionEffect::Defer,
            "AIPC-DECISION-APPROVAL-REQUIRED",
            vec![Obligation::Approval { roles }],
        ),
        Some(RuleOutcome::RateLimit {
            limit,
            window_seconds,
        }) => (
            DecisionEffect::RateLimited,
            "AIPC-DECISION-RATE-LIMIT",
            vec![Obligation::RateLimit {
                limit,
                window_seconds,
            }],
        ),
        None => (
            DecisionEffect::Forbid,
            "AIPC-DECISION-NO-MATCHING-RULE",
            vec![],
        ),
    };
    reason_codes.insert(0, code.to_owned());
    Verdict {
        effect,
        reason_codes,
        obligations,
        matched_rule_ids: evaluation.matched_rule_ids,
    }
}

/// Result of evaluating every rule of a policy against one request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyEvaluation {
    /// Combined outcome; `None` when no rule applied (the caller then forbids).
    pub outcome: Option<RuleOutcome>,
    /// Rules that applied, in policy order.
    pub matched_rule_ids: Vec<String>,
    /// Extra reason codes, e.g. condition evaluation errors (`rule-id: code`).
    pub reason_codes: Vec<String>,
}

/// Evaluates every rule whose action and resource patterns match, then combines the applicable
/// ones with deny-overrides precedence: forbid > quarantine > defer > rate limit > transform >
/// permit. Approval roles and obligations of equally ranked rules are unioned.
///
/// A rule whose condition fails to evaluate applies if it is restrictive and does not apply if
/// it is enabling, so a missing or ill-typed attribute can never widen access.
/// The classification the policy declares for `resource_id`: the most restricted
/// among the data classes that match it, or `None` when none does.
pub fn declared_classification<'a>(
    policy: &'a DecisionPolicy,
    resource_id: &str,
) -> Option<&'a str> {
    let rank = |value: &str| {
        aipl_types::DATA_CLASSIFICATIONS
            .iter()
            .position(|known| *known == value)
    };
    policy
        .data_classes
        .iter()
        .filter(|class| glob_match(&class.pattern, resource_id))
        .map(|class| class.classification.as_str())
        .max_by_key(|classification| rank(classification))
}

pub fn evaluate_policy(policy: &DecisionPolicy, ctx: &EvalContext<'_>) -> PolicyEvaluation {
    let mut applicable: Vec<&DecisionRule> = Vec::new();
    let mut reason_codes = Vec::new();
    // The declaration is the source of truth for classification. An enforcement point
    // that asserts something else (or nothing) does not get to relabel declared data.
    let declared_resource;
    let mut relabelled = false;
    let mut ctx = *ctx;
    if let Some(classification) = declared_classification(policy, ctx.resource_id) {
        let asserted = ctx.resource.get("classification");
        relabelled = asserted.is_some_and(|value| value != classification);
        let mut attributes = match ctx.resource {
            Value::Object(map) => map.clone(),
            _ => serde_json::Map::new(),
        };
        attributes.insert(
            "classification".into(),
            Value::String(classification.to_owned()),
        );
        declared_resource = Value::Object(attributes);
        ctx.resource = &declared_resource;
    }
    let ctx = &ctx;
    for rule in &policy.rules {
        if !glob_match(&rule.action, ctx.action) || !glob_match(&rule.resource, ctx.resource_id) {
            continue;
        }
        let applies = match &rule.condition {
            None => true,
            Some(condition) => match evaluate_condition(condition, ctx) {
                Ok(value) => value,
                Err(error) => {
                    reason_codes.push(format!("{}: {}", rule.id, error.code()));
                    rule.outcome.is_restrictive()
                }
            },
        };
        if applies {
            applicable.push(rule);
        }
    }
    if !reason_codes.is_empty() {
        reason_codes.insert(0, "AIPC-DECISION-CONDITION-ERROR".into());
    }
    if relabelled {
        reason_codes.push("AIPC-DECISION-CLASSIFICATION-OVERRIDDEN".into());
    }
    let Some(top_rank) = applicable.iter().map(|rule| rule.outcome.rank()).max() else {
        return PolicyEvaluation {
            outcome: None,
            matched_rule_ids: Vec::new(),
            reason_codes,
        };
    };
    let winners: Vec<&DecisionRule> = applicable
        .iter()
        .copied()
        .filter(|rule| rule.outcome.rank() == top_rank)
        .collect();
    let outcome = combine_outcomes(&winners);
    PolicyEvaluation {
        outcome: Some(outcome),
        matched_rule_ids: winners.iter().map(|rule| rule.id.clone()).collect(),
        reason_codes,
    }
}

fn combine_outcomes(winners: &[&DecisionRule]) -> RuleOutcome {
    let first = winners[0].outcome.clone();
    match first {
        RuleOutcome::Forbid { .. } | RuleOutcome::Quarantine { .. } => first,
        RuleOutcome::DeferForApproval { .. } => {
            let mut roles: Vec<String> = Vec::new();
            for rule in winners {
                if let RuleOutcome::DeferForApproval { roles: more } = &rule.outcome {
                    for role in more {
                        if !roles.contains(role) {
                            roles.push(role.clone());
                        }
                    }
                }
            }
            RuleOutcome::DeferForApproval { roles }
        }
        RuleOutcome::RateLimit { .. } => winners
            .iter()
            .filter_map(|rule| match rule.outcome {
                RuleOutcome::RateLimit {
                    limit,
                    window_seconds,
                } => Some((limit, window_seconds)),
                _ => None,
            })
            // The tightest limit wins.
            .min_by(|a, b| {
                (a.0 as u128 * b.1.max(1) as u128).cmp(&(b.0 as u128 * a.1.max(1) as u128))
            })
            .map(|(limit, window_seconds)| RuleOutcome::RateLimit {
                limit,
                window_seconds,
            })
            .unwrap_or(first),
        RuleOutcome::Transform { .. } | RuleOutcome::Permit { .. } => {
            let mut obligations: Vec<Obligation> = Vec::new();
            let mut profile = None;
            for rule in winners {
                let (more, rule_profile) = match &rule.outcome {
                    RuleOutcome::Permit { obligations } => (obligations, None),
                    RuleOutcome::Transform {
                        obligations,
                        profile,
                    } => (obligations, Some(profile)),
                    _ => continue,
                };
                if profile.is_none() {
                    profile = rule_profile.cloned();
                }
                for obligation in more {
                    if !obligations.contains(obligation) {
                        obligations.push(obligation.clone());
                    }
                }
            }
            match profile {
                Some(profile) => RuleOutcome::Transform {
                    profile,
                    obligations,
                },
                None => RuleOutcome::Permit { obligations },
            }
        }
    }
}

fn context_digest(request: &DecisionRequest) -> Result<String, DecisionError> {
    if request.context.is_null() && request.resource_attributes.is_null() {
        return Ok(String::new());
    }
    let canonical = serde_json::json!({
        "context": request.context,
        "resourceAttributes": request.resource_attributes,
    });
    Ok(sha256_digest(canonical_json(&canonical).as_bytes()))
}

/// Computes a deterministic request fingerprint binding principal, charter, action, resource,
/// policy identity/hash, tool schema hash, and payload digest.
pub fn compute_request_fingerprint(
    request: &DecisionRequest,
    policy: &DecisionPolicy,
) -> Result<String, DecisionError> {
    let payload_sha256 = payload_digest(&request.payload);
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
    Ok(canonical_sha256(&canonical))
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
    canonical_sha256(&canonical)
}

/// Verifies a v2 `hmac-sha256-jcs-v2` envelope with the shared key.
pub fn verify_signature(envelope: &DecisionEnvelope, key: &[u8]) -> Result<bool, DecisionError> {
    DecisionVerifier::Hmac(key.to_vec()).verify(envelope)
}

/// Canonical bytes every scheme authenticates: the envelope with its signature material
/// removed. The scheme name stays in, so a signature cannot be moved between schemes.
///
/// The bytes are RFC 8785 canonical JSON, so a verifier in another language (the TypeScript
/// gateway) reproduces them from the JSON it received, without knowing the struct layout.
fn unsigned_bytes(envelope: &DecisionEnvelope) -> Result<Vec<u8>, DecisionError> {
    let mut unsigned = envelope.clone();
    unsigned.signature.clear();
    unsigned.signatures.clear();
    let value = serde_json::to_value(&unsigned).map_err(serialization)?;
    Ok(canonical_json(&value).into_bytes())
}

/// SHA-256 (hex) over the canonical JSON of a payload: what `payloadSha256` binds.
pub fn payload_digest(payload: &Value) -> String {
    sha256_digest(canonical_json(payload).as_bytes())
}

fn hmac_envelope(envelope: &DecisionEnvelope, key: &[u8]) -> Result<String, DecisionError> {
    Ok(hmac_sha256(key, &unsigned_bytes(envelope)?))
}

fn envelope_digest(envelope: &DecisionEnvelope) -> Result<String, DecisionError> {
    Ok(sha256_digest(&unsigned_bytes(envelope)?))
}

/// v2 entry point: validates an `hmac-sha256-jcs-v2` envelope with the shared key.
pub fn validate_for_enforcement(
    envelope: &DecisionEnvelope,
    key: &[u8],
    now_epoch: i64,
    expected_tool_schema_hash: &str,
    expected_payload: &Value,
) -> Result<(), DecisionError> {
    validate_for_enforcement_with(
        envelope,
        &DecisionVerifier::Hmac(key.to_vec()),
        now_epoch,
        expected_tool_schema_hash,
        expected_payload,
    )
}

/// Validates an envelope before enforcement: protocol, validity window, bindings to the
/// tool schema and payload, and the signature under the verifier's single scheme.
pub fn validate_for_enforcement_with(
    envelope: &DecisionEnvelope,
    verifier: &DecisionVerifier,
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
    if envelope.issued_at_epoch > now_epoch.saturating_add(DEFAULT_MAX_CLOCK_SKEW_SECONDS)
        || envelope.expires_at_epoch - envelope.issued_at_epoch > MAX_DECISION_TTL_SECONDS
    {
        return Err(DecisionError::Contract(
            "decision validity window is outside protocol bounds".into(),
        ));
    }
    if envelope.tool_schema_hash != expected_tool_schema_hash {
        return Err(DecisionError::ToolSchemaMismatch);
    }
    if envelope.payload_sha256 != payload_digest(expected_payload) {
        return Err(DecisionError::PayloadMismatch);
    }
    if !verifier.verify(envelope)? {
        return Err(DecisionError::InvalidSignature);
    }
    Ok(())
}

/// In-process replay protection. Entries are kept only while the envelope they came from can
/// still be enforced (until `expires_at_epoch` plus clock skew), so memory stays bounded by the
/// decision rate times the TTL instead of growing forever. An expired envelope is rejected by
/// `validate_for_enforcement` before it can reach this guard.
#[derive(Debug, Default)]
pub struct ReplayGuard {
    nonces: BTreeMap<String, i64>,
    idempotency: BTreeMap<String, (String, String, i64)>,
    expiry_queue: std::collections::BinaryHeap<std::cmp::Reverse<(i64, String, String)>>,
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
        self.prune(envelope.issued_at_epoch - DEFAULT_MAX_CLOCK_SKEW_SECONDS);
        if let Some((existing_id, existing_fp, _)) = self.idempotency.get(&envelope.idempotency_key)
        {
            if existing_id == &envelope.decision_id && existing_fp == request_fingerprint {
                return Ok(ReplayOutcome::IdempotentReplay);
            }
            return Err(DecisionError::IdempotencyConflict);
        }
        if self.nonces.contains_key(&envelope.nonce) {
            return Err(DecisionError::NonceReplay);
        }
        let retain_until = envelope
            .expires_at_epoch
            .saturating_add(DEFAULT_MAX_CLOCK_SKEW_SECONDS);
        self.nonces.insert(envelope.nonce.clone(), retain_until);
        self.idempotency.insert(
            envelope.idempotency_key.clone(),
            (
                envelope.decision_id.clone(),
                request_fingerprint.to_owned(),
                retain_until,
            ),
        );
        self.expiry_queue.push(std::cmp::Reverse((
            retain_until,
            envelope.nonce.clone(),
            envelope.idempotency_key.clone(),
        )));
        Ok(ReplayOutcome::Accepted)
    }

    /// Drops entries that can no longer be replayed at `now_epoch`.
    pub fn prune(&mut self, now_epoch: i64) {
        while let Some(std::cmp::Reverse((retain_until, _, _))) = self.expiry_queue.peek() {
            if *retain_until >= now_epoch {
                break;
            }
            let std::cmp::Reverse((retain_until, nonce, key)) =
                self.expiry_queue.pop().expect("peeked");
            if self.nonces.get(&nonce) == Some(&retain_until) {
                self.nonces.remove(&nonce);
            }
            if self
                .idempotency
                .get(&key)
                .is_some_and(|entry| entry.2 == retain_until)
            {
                self.idempotency.remove(&key);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.nonces.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nonces.is_empty()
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
    use aipc_authority::{
        AuthoritySigner, AuthorityTrustStore, CharterDraft, PrincipalIdentity, PrincipalKind,
    };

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
                attributes: Default::default(),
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
            context: serde_json::Value::Null,
            resource_attributes: serde_json::Value::Null,
        }
    }
    fn policy(outcome: RuleOutcome, action: &str) -> DecisionPolicy {
        DecisionPolicy {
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
            .decide(
                &request("delete_everything"),
                &forged,
                &policy(
                    RuleOutcome::Permit {
                        obligations: vec![],
                    },
                    "delete_everything",
                ),
                500,
            )
            .unwrap();
        assert_eq!(decision.effect, DecisionEffect::Forbid);
        assert!(
            decision
                .reason_codes
                .iter()
                .any(|code| code == "AIPC-AUTH-SIGNATURE")
        );
        assert!(!proof.charter_verified);
    }

    #[test]
    fn engine_without_trusted_authority_refuses_every_charter() {
        let (decision, _) = DecisionEngine::new("node", b"01234567890123456789012345678901")
            .unwrap()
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
        assert!(proof.consistent && proof.signature_valid);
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
        assert!(proof.consistent);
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
    fn decision_signers(issuer: &str) -> Vec<AuthoritySigner> {
        vec![
            AuthoritySigner::ecdsa_p384("node-k1", issuer, &[3u8; 48]).unwrap(),
            AuthoritySigner::ml_dsa_65("node-k1", issuer, &[3u8; 32]).unwrap(),
        ]
    }

    fn hybrid_engine() -> DecisionEngine {
        let constitution = engine().constitution.clone();
        DecisionEngine::with_hybrid_signers("aipc-node", decision_signers("aipc-node"))
            .unwrap()
            .with_constitution(constitution)
    }

    fn permit_read() -> DecisionPolicy {
        policy(
            RuleOutcome::Permit {
                obligations: vec![],
            },
            "read",
        )
    }

    /// After a key rotation the engine signs with the new key and still recognises what the
    /// old key signed; a retired key (absent from the trust set) is recognised by nobody.
    #[test]
    fn rotated_engine_verifies_decisions_signed_before_the_rotation() {
        let constitution = engine().constitution.clone();
        let pair = |key_id: &str| {
            let (p384, mldsa) = AuthoritySigner::generate_hybrid_pair(key_id, "aipc-node");
            vec![p384, mldsa]
        };
        let old_keys = pair("dk1");
        let old_public: Vec<_> = old_keys.iter().map(AuthoritySigner::trusted_key).collect();
        let before = DecisionEngine::with_hybrid_signers("aipc-node", old_keys)
            .unwrap()
            .with_constitution(constitution.clone());
        let (old_decision, _) = before
            .decide(&request("read"), &charter(), &permit_read(), 500)
            .unwrap();

        let fresh = || {
            DecisionEngine::with_hybrid_signers("aipc-node", pair("dk2"))
                .unwrap()
                .with_constitution(constitution.clone())
        };
        // Without the previous public keys the old decision is refused.
        let forgetful = fresh();
        assert!(!forgetful.verifier().verify(&old_decision).unwrap());

        let (after, added) = fresh().with_previous_keys(old_public.clone()).unwrap();
        assert_eq!(added, 2);
        assert_eq!(after.signing_key_ids(), ["dk2"]);
        assert!(after.verifier().verify(&old_decision).unwrap());
        let (new_decision, proof) = after
            .decide(&request("read"), &charter(), &permit_read(), 500)
            .unwrap();
        assert!(proof.signature_valid);
        assert!(
            new_decision
                .signatures
                .iter()
                .all(|signature| signature.key_id == "dk2")
        );
        // The old engine was never told about dk2 and does not accept it.
        assert!(!before.verifier().verify(&new_decision).unwrap());

        // Keys of another signer are ignored, and a key id cannot be redefined.
        let (foreign, _) = AuthoritySigner::generate_hybrid_pair("dk9", "someone-else");
        let (_, added) = fresh().with_previous_keys([foreign.trusted_key()]).unwrap();
        assert_eq!(added, 0);
        let (impostor, _) = AuthoritySigner::generate_hybrid_pair("dk2", "aipc-node");
        assert!(
            fresh()
                .with_previous_keys([impostor.trusted_key()])
                .is_err()
        );
        // The shared-key scheme has no public keys to carry over.
        assert!(engine().with_previous_keys(old_public).is_err());
    }

    /// A signed MCP decision shared with the TypeScript gateway tests
    /// (`tests/fixtures/mcp-decision.json`): both languages verify the same bytes, so a
    /// change to canonicalization or signing that one side does not follow fails here or
    /// there. Regenerate with `AIPC_WRITE_FIXTURES=1 cargo test -p aipc-decision fixture`.
    #[test]
    fn cross_language_decision_fixture() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../tests/fixtures/mcp-decision.json");
        let trust = AuthorityTrustStore::default().with_keys(
            decision_signers("aipc-node")
                .iter()
                .map(AuthoritySigner::trusted_key),
        );
        if std::env::var("AIPC_WRITE_FIXTURES").is_ok() {
            let tool_definition = serde_json::json!({
                "name": "web",
                "title": "Web search",
                "description": "Searches the public web.",
                "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}, "limit": {"type": "number"}}},
                "annotations": {"readOnlyHint": true}
            });
            let arguments = serde_json::json!({"query": "lógica de Kleene \u{1f600}", "limit": 12.5, "page": 1.0});
            let mut mcp_charter = charter();
            mcp_charter.draft.capabilities = vec!["mcp.search.web".into()];
            let mut mcp_charter =
                CharterEnvelope::issue_signed(mcp_charter.draft, &signer()).unwrap();
            mcp_charter.add_signature(&signer_mldsa()).unwrap();
            let mut policy = permit_read();
            policy.rules[0].action = "mcp.search.web".into();
            policy.rules[0].resource = "mcp/search/web".into();
            let request = DecisionRequest {
                request_id: "call-1".into(),
                principal_id: "agent".into(),
                charter_id: "c".into(),
                action: "mcp.search.web".into(),
                resource: "mcp/search/web".into(),
                payload: arguments.clone(),
                tool_schema_hash: canonical_sha256(&tool_definition),
                nonce: "mcp:agent:call-1".into(),
                idempotency_key: "mcp:agent:call-1".into(),
                requested_at_epoch: 500,
                context: serde_json::json!({"server_trust": "approved"}),
                resource_attributes: serde_json::Value::Null,
            };
            let (decision, _) = hybrid_engine()
                .decide(&request, &mcp_charter, &policy, 500)
                .unwrap();
            assert_eq!(decision.effect, DecisionEffect::Permit, "{decision:?}");
            let fixture = serde_json::json!({
                "description": "Signed by aipc-decision with throwaway test keys; verified by both languages.",
                "now": 500,
                "server": "search",
                "callId": "call-1",
                "principalId": "agent",
                "charterId": "c",
                "toolDefinition": tool_definition,
                "arguments": arguments,
                "trust": trust,
                "decision": decision,
            });
            std::fs::write(
                &path,
                serde_json::to_string_pretty(&fixture).unwrap() + "\n",
            )
            .unwrap();
        }
        let fixture: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let decision: DecisionEnvelope =
            serde_json::from_value(fixture["decision"].clone()).unwrap();
        let verifier = DecisionVerifier::hybrid(trust).unwrap();
        validate_for_enforcement_with(
            &decision,
            &verifier,
            500,
            &canonical_sha256(&fixture["toolDefinition"]),
            &fixture["arguments"],
        )
        .unwrap();
    }

    /// A third party holding only public keys verifies a hybrid decision, and nothing
    /// short of both private keys produces an envelope it accepts.
    #[test]
    fn hybrid_decision_signatures_verify_with_public_keys_only() {
        let engine = hybrid_engine();
        let (decision, proof) = engine
            .decide(&request("read"), &charter(), &permit_read(), 500)
            .unwrap();
        assert!(proof.consistent && proof.signature_valid);
        assert_eq!(decision.signature_scheme, SIGNATURE_SCHEME_HYBRID);
        assert_eq!(decision.signatures.len(), 2);

        // The verifier is rebuilt from public keys alone, as an auditor would.
        let public = AuthorityTrustStore::default().with_keys(
            decision_signers("aipc-node")
                .iter()
                .map(AuthoritySigner::trusted_key),
        );
        let verifier = DecisionVerifier::hybrid(public.clone()).unwrap();
        assert!(verifier.verify(&decision).unwrap());
        let payload = serde_json::json!({"value":"secret"});
        validate_for_enforcement_with(
            &decision,
            &verifier,
            500,
            &decision.tool_schema_hash,
            &payload,
        )
        .unwrap();

        // Any change to the signed content breaks it.
        let mut widened = decision.clone();
        widened.action = "delete".into();
        assert!(!verifier.verify(&widened).unwrap());
        let mut flipped = decision.clone();
        flipped.effect = DecisionEffect::Forbid;
        assert!(!verifier.verify(&flipped).unwrap());
        // Recomputing the digest does not help without the private keys.
        widened.signature = envelope_digest(&widened).unwrap();
        assert!(!verifier.verify(&widened).unwrap());

        // Stripping either signature fails closed, even if the trust store on disk
        // was edited to require only one algorithm.
        for alg in [ALG_ECDSA_P384_SHA384, ALG_ML_DSA_65] {
            let mut stripped = decision.clone();
            stripped.signatures.retain(|signature| signature.alg != alg);
            assert!(!verifier.verify(&stripped).unwrap(), "{alg}");
            let lax =
                DecisionVerifier::hybrid(public.clone().with_required_algs(vec![alg.to_string()]))
                    .unwrap();
            let mut only = decision.clone();
            only.signatures.retain(|signature| signature.alg == alg);
            assert!(!lax.verify(&only).unwrap(), "{alg}");
        }

        // Keys of another issuer, or unknown keys, are not accepted for this signer.
        let rogue = DecisionEngine::with_hybrid_signers(
            "aipc-node",
            vec![
                AuthoritySigner::ecdsa_p384("node-k1", "aipc-node", &[4u8; 48]).unwrap(),
                AuthoritySigner::ml_dsa_65("node-k1", "aipc-node", &[4u8; 32]).unwrap(),
            ],
        )
        .unwrap()
        .with_constitution(engine.constitution.clone());
        let (forged, _) = rogue
            .decide(&request("read"), &charter(), &permit_read(), 500)
            .unwrap();
        assert!(!verifier.verify(&forged).unwrap());
        let mut renamed = decision.clone();
        renamed.signer_id = "other-node".into();
        assert!(!verifier.verify(&renamed).unwrap());

        // Signing keys must belong to the signer and cover both algorithms.
        assert!(
            DecisionEngine::with_hybrid_signers("aipc-node", decision_signers("else")).is_err()
        );
        let mut one = decision_signers("aipc-node");
        one.pop();
        assert!(DecisionEngine::with_hybrid_signers("aipc-node", one).is_err());
    }

    /// Each verifier accepts one scheme: knowing the old shared key buys nothing against
    /// a hybrid verifier, and a hybrid envelope is not accepted as a MAC.
    #[test]
    fn decision_signature_scheme_cannot_be_downgraded() {
        const KEY: &[u8] = b"01234567890123456789012345678901";
        let (hmac_decision, _) = engine()
            .decide(&request("read"), &charter(), &permit_read(), 500)
            .unwrap();
        let (hybrid_decision, _) = hybrid_engine()
            .decide(&request("read"), &charter(), &permit_read(), 500)
            .unwrap();
        let hybrid = hybrid_engine().verifier().clone();
        let hmac = DecisionVerifier::hmac(KEY).unwrap();
        assert!(hmac.verify(&hmac_decision).unwrap());
        assert!(hybrid.verify(&hybrid_decision).unwrap());
        assert!(!hybrid.verify(&hmac_decision).unwrap());
        assert!(!hmac.verify(&hybrid_decision).unwrap());

        // Attacker who knows the MAC key relabels a hybrid envelope as HMAC and MACs it.
        let mut relabelled = hybrid_decision.clone();
        relabelled.signature_scheme = SIGNATURE_SCHEME_HMAC.into();
        relabelled.effect = DecisionEffect::Permit;
        relabelled.signature = hmac_envelope(&relabelled, KEY).unwrap();
        assert!(!hybrid.verify(&relabelled).unwrap());
        assert!(
            !hmac.verify(&relabelled).unwrap(),
            "MAC envelopes carry no signatures"
        );

        // And the reverse: a MAC envelope relabelled as hybrid with a matching digest.
        let mut promoted = hmac_decision.clone();
        promoted.signature_scheme = SIGNATURE_SCHEME_HYBRID.into();
        promoted.signature = envelope_digest(&promoted).unwrap();
        assert!(!hybrid.verify(&promoted).unwrap());

        // v2 envelopes keep their wire shape: no `signatures` member is emitted.
        let wire = serde_json::to_value(&hmac_decision).unwrap();
        assert!(wire.get("signatures").is_none());
        assert_eq!(wire["signatureScheme"], "hmac-sha256-jcs-v2");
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

        // max_risk("low") is a precondition: no declared risk level means no permit...
        let (unknown_risk, _) = engine()
            .decide(&request("read"), &charter(), policy, 500)
            .unwrap();
        assert_eq!(unknown_risk.effect, DecisionEffect::Forbid);
        // ...a critical request is refused...
        let mut critical = request("read");
        critical.context = serde_json::json!({"risk_level": "critical"});
        let (critical_decision, _) = engine().decide(&critical, &charter(), policy, 500).unwrap();
        assert_eq!(critical_decision.effect, DecisionEffect::Forbid);
        // ...and a low-risk request is permitted.
        let mut low = request("read");
        low.context = serde_json::json!({"risk_level": "low"});
        let (permit_decision, permit_proof) =
            engine().decide(&low, &charter(), policy, 500).unwrap();
        assert_eq!(permit_decision.effect, DecisionEffect::Permit);
        assert!(permit_proof.consistent);
        assert!(
            permit_decision
                .obligations
                .iter()
                .any(|o| matches!(o, Obligation::Audit { level } if level == "full"))
        );
        assert!(
            permit_decision
                .obligations
                .iter()
                .any(|o| matches!(o, Obligation::Audit { level } if level == "max_risk:low"))
        );

        let (forbid_decision, forbid_proof) = engine()
            .decide(&request("draft"), &charter(), policy, 500)
            .unwrap();
        assert_eq!(forbid_decision.effect, DecisionEffect::Forbid);
        assert!(forbid_proof.consistent);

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
        let bad_ir =
            aipl_compiler::compile_to_governance_ir("cond.aipl", unsupported_condition).unwrap();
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
        // v3: quarantine is a first-class runtime outcome.
        let q_ir = aipl_compiler::compile_to_governance_ir("q.aipl", unsupported_effect).unwrap();
        let lowered = DecisionPolicy::from_governance_ir(&q_ir).unwrap();
        assert!(matches!(
            lowered[0].rules[0].outcome,
            RuleOutcome::Quarantine { .. }
        ));
    }

    fn rule(
        id: &str,
        action: &str,
        resource: &str,
        outcome: RuleOutcome,
        condition: Option<ConditionExpression>,
    ) -> DecisionRule {
        DecisionRule {
            id: id.into(),
            action: action.into(),
            resource: resource.into(),
            outcome,
            condition,
            layer: RuleLayer::Policy,
        }
    }

    fn when(source: &str) -> Option<ConditionExpression> {
        let text = format!(
            "policy p {{\n  default = forbid\n  rule r {{\n    effect = permit\n    when = {source}\n    target {{\n      actions = [\"a\"]\n      resources = [\"b\"]\n    }}\n  }}\n}}\n"
        );
        let ir = aipl_compiler::compile_to_governance_ir("w.aipl", &text).unwrap();
        match &ir.declarations[0] {
            Declaration::Policy(policy) => policy.rules[0].condition.clone(),
            _ => panic!("expected policy"),
        }
    }

    fn multi(rules: Vec<DecisionRule>) -> DecisionPolicy {
        DecisionPolicy {
            data_classes: Vec::new(),
            id: "p".into(),
            semantic_hash: format!("sha256:{}", "b".repeat(64)),
            rules,
        }
    }

    fn permit() -> RuleOutcome {
        RuleOutcome::Permit {
            obligations: vec![],
        }
    }

    fn lower_one(source: &str) -> DecisionPolicy {
        let ir = aipl_compiler::compile_to_governance_ir("legacy.aipl", source).unwrap();
        DecisionPolicy::from_governance_ir(&ir).unwrap().remove(0)
    }

    #[test]
    fn legacy_module_require_approval_defers_instead_of_permitting() {
        // v2 compiled this to a permit with an audit label "approval": no approval at all.
        let policy = lower_one(
            "module m\nconstitution c {\n  authority root\n}\npolicy Read {\n  require approval:owner\n}\n",
        );
        let (decision, _) = engine()
            .decide(&request("read"), &charter(), &policy, 500)
            .unwrap();
        assert_eq!(decision.effect, DecisionEffect::Defer);
        assert_eq!(
            decision.obligations,
            vec![Obligation::Approval {
                roles: vec!["owner".into()]
            }]
        );
        // A bare `require approval` names no approver and is rejected at compile time.
        assert!(
            aipl_compiler::compile_to_governance_ir(
                "x",
                "module m\npolicy Read {\n  require approval\n}\n"
            )
            .is_err()
        );
    }

    #[test]
    fn legacy_module_requirements_are_preconditions_and_never_grants() {
        // `require X for read` used to create a standalone permit for `read`.
        let policy = lower_one(
            "module m\nconstitution c {\n  authority root\n  require review for read\n}\ncharter a {\n  principal agent\n  permit draft # comment\n}\n",
        );
        let (decision, _) = engine()
            .decide(&request("read"), &charter(), &policy, 500)
            .unwrap();
        assert_eq!(decision.effect, DecisionEffect::Forbid);
        assert!(policy.rules.iter().all(|rule| !rule.action.contains('#')));
        // A permit that exists elsewhere gets the precondition attached.
        let policy = lower_one(
            "module m\nconstitution c {\n  authority root\n  permit read\n  require review for read\n}\n",
        );
        let (without, _) = engine()
            .decide(&request("read"), &charter(), &policy, 500)
            .unwrap();
        assert_eq!(without.effect, DecisionEffect::Forbid);
        let mut with = request("read");
        with.context = serde_json::json!({"evidence": ["review"]});
        let (with, _) = engine().decide(&with, &charter(), &policy, 500).unwrap();
        assert_eq!(with.effect, DecisionEffect::Permit);
    }

    #[test]
    fn aipl3_scenarios_run_on_the_production_evaluator() {
        let source = r#"
aipl 3;
module demo;
constitution root { authority "board"; forbid "*" when context.contains_pii == true; }
charter bot { principal "agent:bot"; permit ["invoice.*"]; forbid "invoice.delete"; attribute team = "fin"; }
policy invoices {
  default forbid;
  rule read { permit "invoice.read" when principal.team == "fin"; }
  rule pay { defer "invoice.pay" when payload.amount >= 1000 require approval("cfo"); }
  rule pay_small { permit "invoice.pay" when payload.amount < 1000 require audit("full"); }
}
scenario read_ok { charter bot; action "invoice.read"; context { contains_pii = false } expect permit; }
scenario pii_blocks { charter bot; action "invoice.read"; context { contains_pii = true } expect forbid; }
scenario pii_unknown_blocks { charter bot; action "invoice.read"; expect forbid; }
scenario delete_prohibited { charter bot; action "invoice.delete"; context { contains_pii = false } expect forbid; }
scenario big_pay { charter bot; action "invoice.pay"; payload { amount = 5000 } context { contains_pii = false } expect defer approval("cfo"); }
scenario wrong_expectation { charter bot; action "invoice.pay"; payload { amount = 5 } context { contains_pii = false } expect forbid; }
"#;
        let module = aipl_compiler::v3::compile_module("demo.aipl", source).unwrap();
        let results = scenario::run_scenarios(&module).unwrap();
        let failed: Vec<_> = results
            .iter()
            .filter(|r| !r.passed)
            .map(|r| r.id.as_str())
            .collect();
        assert_eq!(failed, vec!["wrong_expectation"], "{results:#?}");
    }

    /// Declared data classes decide `resource.classification`: the most restricted
    /// matching declaration wins and the enforcement point cannot relabel the resource.
    #[test]
    fn declared_classification_overrides_what_the_request_asserts() {
        let module = aipl_compiler::v3::compile_module(
            "inv.aipl",
            r#"aipl 3;
data ledgers { resources "ledger/*"; classification "internal"; }
data payroll { resources "ledger/payroll/*"; classification "pii"; }
policy p {
  permit "read" on "ledger/*" when resource.classification <= "confidential";
  permit "read" when resource.id like "notes/*" and resource.classification <= "confidential";
}
"#,
        )
        .unwrap();
        let policy = DecisionPolicy::from_governance_ir(&module.ir)
            .unwrap()
            .remove(0);
        assert_eq!(
            declared_classification(&policy, "ledger/2026.csv"),
            Some("internal")
        );
        assert_eq!(
            declared_classification(&policy, "ledger/payroll/may.csv"),
            Some("pii")
        );
        assert_eq!(declared_classification(&policy, "notes/todo.md"), None);

        let decide = |resource: &str, attributes: Value| {
            authorize(
                &["*"],
                &[],
                &policy,
                &EvalContext {
                    action: "read",
                    principal_id: "agent:a",
                    principal: &Value::Null,
                    resource_id: resource,
                    resource: &attributes,
                    context: &Value::Null,
                    payload: &Value::Null,
                },
            )
        };
        // Nothing asserted: the declaration supplies the classification.
        assert_eq!(
            decide("ledger/2026.csv", Value::Null).effect,
            DecisionEffect::Permit
        );
        assert_eq!(
            decide("ledger/payroll/may.csv", Value::Null).effect,
            DecisionEffect::Forbid
        );
        // Asserting a lower classification does not open the payroll.
        let lied = decide(
            "ledger/payroll/may.csv",
            serde_json::json!({"classification": "public"}),
        );
        assert_eq!(lied.effect, DecisionEffect::Forbid);
        assert!(
            lied.reason_codes
                .iter()
                .any(|code| code == "AIPC-DECISION-CLASSIFICATION-OVERRIDDEN"),
            "{:?}",
            lied.reason_codes
        );
        // Asserting a higher one does not close declared-internal data either: one truth.
        let cautious = decide(
            "ledger/2026.csv",
            serde_json::json!({"classification": "secret"}),
        );
        assert_eq!(cautious.effect, DecisionEffect::Permit);
        // Undeclared resources still rely on the asserted attribute, and fail closed without it.
        assert_eq!(
            decide(
                "notes/todo.md",
                serde_json::json!({"classification": "internal"})
            )
            .effect,
            DecisionEffect::Permit
        );
        assert_eq!(
            decide("notes/todo.md", Value::Null).effect,
            DecisionEffect::Forbid
        );

        // The declarations are part of what the policy hash commits to.
        let mut without = policy.clone();
        without.data_classes.clear();
        assert_ne!(
            policy.compute_semantic_hash(),
            without.compute_semantic_hash()
        );
    }

    #[test]
    fn replay_guard_memory_is_bounded_by_ttl() {
        let policy = policy(
            RuleOutcome::Permit {
                obligations: vec![],
            },
            "read",
        );
        let mut guard = ReplayGuard::default();
        for i in 0..50 {
            let mut req = request("read");
            req.request_id = format!("r{i}");
            req.nonce = format!("n{i}");
            req.idempotency_key = format!("k{i}");
            req.requested_at_epoch = 500 + i * 10;
            let (decision, _) = engine()
                .decide(&req, &charter(), &policy, 500 + i * 10)
                .unwrap();
            assert_eq!(guard.accept(&decision).unwrap(), ReplayOutcome::Accepted);
            assert_eq!(
                guard.accept(&decision).unwrap(),
                ReplayOutcome::IdempotentReplay
            );
        }
        // TTL 60s + 60s skew retention at 10s spacing keeps roughly 18 live entries, not 50.
        assert!(guard.len() < 20, "guard kept {}", guard.len());
    }

    #[test]
    fn conditions_gate_permits_on_payload_and_context() {
        let policy = multi(vec![
            rule(
                "small",
                "read",
                "rec*",
                permit(),
                when("lt(payload.amount, 1000)"),
            ),
            rule(
                "large",
                "read",
                "rec*",
                RuleOutcome::DeferForApproval {
                    roles: vec!["cfo".into()],
                },
                when("gte(payload.amount, 1000)"),
            ),
        ]);
        let mut small = request("read");
        small.payload = serde_json::json!({"amount": 10});
        let (decision, _) = engine().decide(&small, &charter(), &policy, 500).unwrap();
        assert_eq!(decision.effect, DecisionEffect::Permit);
        assert_eq!(decision.matched_rule_ids, vec!["small".to_string()]);

        let mut large = request("read");
        large.payload = serde_json::json!({"amount": 5000});
        let (decision, _) = engine().decide(&large, &charter(), &policy, 500).unwrap();
        assert_eq!(decision.effect, DecisionEffect::Defer);
        assert_eq!(
            decision.obligations,
            vec![Obligation::Approval {
                roles: vec!["cfo".into()]
            }]
        );
    }

    #[test]
    fn missing_attribute_never_widens_access() {
        // Permit guarded by a condition on an absent attribute: does not apply.
        // Forbid guarded by a condition on an absent attribute: applies (fail closed).
        let policy = multi(vec![
            rule("p", "read", "*", permit(), None),
            rule(
                "f",
                "read",
                "*",
                RuleOutcome::Forbid {
                    reason: "pii".into(),
                },
                when("eq(context.contains_pii, true)"),
            ),
        ]);
        let (decision, _) = engine()
            .decide(&request("read"), &charter(), &policy, 500)
            .unwrap();
        assert_eq!(decision.effect, DecisionEffect::Forbid);
        assert!(
            decision
                .reason_codes
                .iter()
                .any(|code| code == "AIPC-DECISION-CONDITION-ERROR")
        );

        let mut clean = request("read");
        clean.context = serde_json::json!({"contains_pii": false});
        let (decision, _) = engine().decide(&clean, &charter(), &policy, 500).unwrap();
        assert_eq!(decision.effect, DecisionEffect::Permit);
        assert_ne!(decision.context_sha256, "");
        assert!(verify_signature(&decision, b"01234567890123456789012345678901").unwrap());
    }

    #[test]
    fn deny_overrides_and_approvals_union() {
        let policy = multi(vec![
            rule(
                "d1",
                "read",
                "*",
                RuleOutcome::DeferForApproval {
                    roles: vec!["a".into()],
                },
                None,
            ),
            rule(
                "d2",
                "read",
                "record",
                RuleOutcome::DeferForApproval {
                    roles: vec!["b".into(), "a".into()],
                },
                None,
            ),
            rule("p", "read", "*", permit(), None),
        ]);
        let (decision, _) = engine()
            .decide(&request("read"), &charter(), &policy, 500)
            .unwrap();
        assert_eq!(decision.effect, DecisionEffect::Defer);
        assert_eq!(
            decision.obligations,
            vec![Obligation::Approval {
                roles: vec!["a".into(), "b".into()]
            }]
        );
        assert_eq!(
            decision.matched_rule_ids,
            vec!["d1".to_string(), "d2".to_string()]
        );

        let policy = multi(vec![
            rule(
                "q",
                "re*",
                "*",
                RuleOutcome::Quarantine { reason: "x".into() },
                None,
            ),
            rule("p", "read", "*", permit(), None),
        ]);
        let (decision, _) = engine()
            .decide(&request("read"), &charter(), &policy, 500)
            .unwrap();
        assert_eq!(decision.effect, DecisionEffect::Quarantine);
    }

    #[test]
    fn principal_attributes_come_from_the_signed_charter() {
        let mut draft = charter().draft;
        draft
            .attributes
            .insert("department".into(), serde_json::json!("finance"));
        let mut signed = CharterEnvelope::issue_signed(draft, &signer()).unwrap();
        signed.add_signature(&signer_mldsa()).unwrap();
        let policy = multi(vec![rule(
            "p",
            "read",
            "*",
            permit(),
            when("eq(principal.department, \"finance\")"),
        )]);
        let (decision, _) = engine()
            .decide(&request("read"), &signed, &policy, 500)
            .unwrap();
        assert_eq!(decision.effect, DecisionEffect::Permit);
        // Without the attribute the permit cannot apply.
        let (decision, _) = engine()
            .decide(&request("read"), &charter(), &policy, 500)
            .unwrap();
        assert_eq!(decision.effect, DecisionEffect::Forbid);
    }

    #[test]
    fn server_clock_rejects_excessive_skew_and_caps_ttl() {
        let mut skewed = request("read");
        skewed.requested_at_epoch = 500 + 358 * 86_400;
        let err = engine()
            .decide(
                &skewed,
                &charter(),
                &policy(
                    RuleOutcome::Permit {
                        obligations: vec![],
                    },
                    "read",
                ),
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
                &policy(
                    RuleOutcome::Permit {
                        obligations: vec![],
                    },
                    "read",
                ),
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
        budgeted_charter
            .draft
            .budgets
            .push(aipc_authority::AuthorityBudget {
                id: "read-calls".into(),
                limit: UnitValue::Count(2),
                window_seconds: 60,
            });
        budgeted_charter.content_sha256 =
            aipc_authority::charter_content_digest(&budgeted_charter.draft).unwrap();
        budgeted_charter.attestation.payload_sha256 = budgeted_charter.content_sha256.clone();
        budgeted_charter.add_signature(&signer()).unwrap();
        budgeted_charter.add_signature(&signer_mldsa()).unwrap();

        let pol = policy(
            RuleOutcome::Permit {
                obligations: vec![],
            },
            "read",
        );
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
        assert!(
            dec3.reason_codes
                .iter()
                .any(|code| code == "AIPC-DECISION-BUDGET-EXCEEDED")
        );
    }
}
