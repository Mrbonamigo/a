use serde::{Deserialize, Serialize};

pub mod pattern;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SourcePosition {
    pub offset: usize,
    pub line: usize,
    pub column: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SourceMap {
    pub source_id: String,
    pub start: SourcePosition,
    pub end: SourcePosition,
}

impl SourceMap {
    pub fn detached() -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    Permit,
    Forbid,
    Defer,
    Quarantine,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorityRef {
    pub principal_id: String,
    pub charter_id: Option<String>,
    pub delegation_chain: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    PolicyHash,
    DecisionTrace,
    ApprovalRecord,
    Attestation,
    Observation,
    Artifact,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceRequirement {
    pub kind: EvidenceKind,
    pub required: bool,
    pub maximum_age_seconds: Option<u64>,
    pub verifier_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "unit", content = "value", rename_all = "snake_case")]
pub enum UnitValue {
    DurationSeconds(u64),
    RatioBasisPoints(u32),
    Count(u64),
    Bytes(u64),
    CurrencyMinorUnits { currency: String, amount: i64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ValueExpression {
    Reference { path: Vec<String> },
    String { value: String },
    Number { value: String },
    Boolean { value: bool },
    Array { items: Vec<ValueExpression> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComparisonOperator {
    Eq,
    Neq,
    In,
    Contains,
    Lt,
    Lte,
    Gt,
    Gte,
    /// Glob match: `*` stands for any run of characters (AIPL 3).
    Like,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConditionExpression {
    All {
        operands: Vec<ConditionExpression>,
    },
    Any {
        operands: Vec<ConditionExpression>,
    },
    Not {
        operand: Box<ConditionExpression>,
    },
    Comparison {
        operator: ComparisonOperator,
        left: ValueExpression,
        right: ValueExpression,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Requirement {
    Approval { mode: String, roles: Vec<String> },
    Audit { level: String },
    MaximumRisk { level: String },
    Evidence { requirement: EvidenceRequirement },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleTarget {
    pub actions: Vec<String>,
    pub resources: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyRule {
    pub id: String,
    pub effect: Effect,
    pub target: RuleTarget,
    pub condition: Option<ConditionExpression>,
    pub requirements: Vec<Requirement>,
    pub reason: Option<String>,
    pub tags: Vec<String>,
    pub source_map: SourceMap,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Constitution {
    pub id: String,
    pub version: String,
    pub authority: AuthorityRef,
    pub policy_ids: Vec<String>,
    pub evidence: Vec<EvidenceRequirement>,
    pub source_map: SourceMap,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Charter {
    pub id: String,
    pub owner: AuthorityRef,
    pub purpose: String,
    pub allowed_actions: Vec<String>,
    pub forbidden_actions: Vec<String>,
    pub budgets: Vec<UnitValue>,
    pub evidence: Vec<EvidenceRequirement>,
    pub source_map: SourceMap,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Policy {
    pub id: String,
    pub version: String,
    pub default_effect: Effect,
    pub authority: Option<AuthorityRef>,
    pub rules: Vec<PolicyRule>,
    pub evidence: Vec<EvidenceRequirement>,
    pub source_map: SourceMap,
    /// Declared data classes (AIPL 3 `data` declarations). The classification of a
    /// resource they match comes from here, not from the enforcement point.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub data_classes: Vec<DataClass>,
}

/// Resources matching `pattern` carry `classification`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataClass {
    pub pattern: String,
    pub classification: String,
}

/// Risk levels, least to most severe.
pub const RISK_LEVELS: &[&str] = &["low", "medium", "high", "critical"];
/// Data classifications, least to most restricted.
pub const DATA_CLASSIFICATIONS: &[&str] = &[
    "public",
    "internal",
    "confidential",
    "restricted",
    "pii",
    "secret",
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Exception {
    pub id: String,
    pub policy_id: String,
    pub authority: AuthorityRef,
    pub effect: Effect,
    pub expires_after: UnitValue,
    pub evidence: Vec<EvidenceRequirement>,
    pub source_map: SourceMap,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Claim {
    pub id: String,
    pub subject: String,
    pub predicate: String,
    pub evidence: Vec<EvidenceRequirement>,
    pub source_map: SourceMap,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Assurance {
    pub id: String,
    pub claim_ids: Vec<String>,
    pub verifier: AuthorityRef,
    pub required_evidence: Vec<EvidenceRequirement>,
    pub source_map: SourceMap,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Scenario {
    pub id: String,
    pub actor: AuthorityRef,
    pub action: String,
    pub resource: String,
    pub expected_effect: Effect,
    pub source_map: SourceMap,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Decision {
    pub id: String,
    pub policy_id: String,
    pub effect: Effect,
    pub authority: AuthorityRef,
    pub evidence: Vec<EvidenceRequirement>,
    pub source_map: SourceMap,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Attestation {
    pub id: String,
    pub issuer: AuthorityRef,
    pub subject: String,
    pub evidence: Vec<EvidenceRequirement>,
    pub valid_for: UnitValue,
    pub source_map: SourceMap,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_effects_are_exhaustive_and_serializable() {
        let values = [
            Effect::Permit,
            Effect::Forbid,
            Effect::Defer,
            Effect::Quarantine,
        ];
        assert_eq!(
            serde_json::to_string(&values).unwrap(),
            r#"["permit","forbid","defer","quarantine"]"#
        );
    }

    #[test]
    fn authority_evidence_and_units_are_not_generic_maps() {
        let authority = AuthorityRef {
            principal_id: "owner".into(),
            charter_id: Some("charter".into()),
            delegation_chain: vec!["constitution".into()],
        };
        let evidence = EvidenceRequirement {
            kind: EvidenceKind::DecisionTrace,
            required: true,
            maximum_age_seconds: Some(300),
            verifier_id: Some("verifier".into()),
        };
        let budget = UnitValue::CurrencyMinorUnits {
            currency: "USD".into(),
            amount: 1250,
        };
        assert_eq!(authority.principal_id, "owner");
        assert!(evidence.required);
        assert!(matches!(
            budget,
            UnitValue::CurrencyMinorUnits { amount: 1250, .. }
        ));
    }
}
