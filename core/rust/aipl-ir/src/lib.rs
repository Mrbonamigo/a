pub use aipc_crypto::{constant_time_eq, hmac_sha256, sha256_bytes, sha256_digest};
use aipl_types::{
    Assurance, Attestation, Charter, Claim, Constitution, Decision, Exception, Policy, Scenario,
    SourceMap,
};
use serde::{Deserialize, Serialize};

pub const GOVERNANCE_IR_VERSION: &str = "aipc.governance-ir.v2";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum Declaration {
    Constitution(Constitution),
    Charter(Charter),
    Policy(Policy),
    Exception(Exception),
    Claim(Claim),
    Assurance(Assurance),
    Scenario(Scenario),
    Decision(Decision),
    Attestation(Attestation),
}

impl Declaration {
    pub fn id(&self) -> &str {
        match self {
            Self::Constitution(value) => &value.id,
            Self::Charter(value) => &value.id,
            Self::Policy(value) => &value.id,
            Self::Exception(value) => &value.id,
            Self::Claim(value) => &value.id,
            Self::Assurance(value) => &value.id,
            Self::Scenario(value) => &value.id,
            Self::Decision(value) => &value.id,
            Self::Attestation(value) => &value.id,
        }
    }

    fn kind_order(&self) -> u8 {
        match self {
            Self::Constitution(_) => 0,
            Self::Charter(_) => 1,
            Self::Policy(_) => 2,
            Self::Exception(_) => 3,
            Self::Claim(_) => 4,
            Self::Assurance(_) => 5,
            Self::Scenario(_) => 6,
            Self::Decision(_) => 7,
            Self::Attestation(_) => 8,
        }
    }

    fn normalize(&mut self) {
        match self {
            Self::Constitution(value) => {
                value.policy_ids.sort();
                value.evidence.sort();
            }
            Self::Charter(value) => {
                value.allowed_actions.sort();
                value.forbidden_actions.sort();
                value.evidence.sort();
            }
            Self::Policy(value) => {
                value.rules.sort_by(|left, right| left.id.cmp(&right.id));
                value.evidence.sort();
                for rule in &mut value.rules {
                    rule.target.actions.sort();
                    rule.target.resources.sort();
                    rule.tags.sort();
                    rule.requirements
                        .sort_by_key(|item| serde_json::to_string(item).unwrap());
                }
            }
            Self::Exception(value) => value.evidence.sort(),
            Self::Claim(value) => value.evidence.sort(),
            Self::Assurance(value) => {
                value.claim_ids.sort();
                value.required_evidence.sort();
            }
            Self::Decision(value) => value.evidence.sort(),
            Self::Attestation(value) => value.evidence.sort(),
            Self::Scenario(_) => {}
        }
    }

    fn detach_source(&mut self) {
        match self {
            Self::Constitution(value) => value.source_map = SourceMap::detached(),
            Self::Charter(value) => value.source_map = SourceMap::detached(),
            Self::Policy(value) => {
                value.source_map = SourceMap::detached();
                for rule in &mut value.rules {
                    rule.source_map = SourceMap::detached();
                }
            }
            Self::Exception(value) => value.source_map = SourceMap::detached(),
            Self::Claim(value) => value.source_map = SourceMap::detached(),
            Self::Assurance(value) => value.source_map = SourceMap::detached(),
            Self::Scenario(value) => value.source_map = SourceMap::detached(),
            Self::Decision(value) => value.source_map = SourceMap::detached(),
            Self::Attestation(value) => value.source_map = SourceMap::detached(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LegacyField {
    pub node_path: String,
    pub name: String,
    pub raw_value: String,
    pub source_map: SourceMap,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispositionStatus {
    TypedDestination,
    CompatibilityDestination,
    Quarantine,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeDisposition {
    pub source_path: String,
    pub node_path: String,
    pub source_kind: String,
    pub destination: String,
    pub status: DispositionStatus,
    pub reason_code: Option<String>,
    pub source_map: SourceMap,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationAmbiguity {
    pub node_path: String,
    pub code: String,
    pub detail: String,
    pub preserved_source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompatibilityNamespace {
    pub namespace: String,
    pub source_sha256: String,
    pub preserved_source: String,
    pub legacy_fields: Vec<LegacyField>,
    pub dispositions: Vec<NodeDisposition>,
    pub ambiguities: Vec<MigrationAmbiguity>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernanceIr {
    pub schema_version: String,
    pub module: String,
    pub declarations: Vec<Declaration>,
    pub compatibility: Option<CompatibilityNamespace>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalEnvelope<'a> {
    schema_version: &'a str,
    module: &'a str,
    declarations: &'a [Declaration],
}

impl GovernanceIr {
    pub fn normalize(&mut self) {
        for declaration in &mut self.declarations {
            declaration.normalize();
        }
        self.declarations.sort_by(|left, right| {
            (left.kind_order(), left.id()).cmp(&(right.kind_order(), right.id()))
        });
    }

    pub fn canonical_json(&self) -> String {
        let mut normalized = self.clone();
        normalized.normalize();
        for declaration in &mut normalized.declarations {
            declaration.detach_source();
        }
        serde_json::to_string(&CanonicalEnvelope {
            schema_version: &normalized.schema_version,
            module: &normalized.module,
            declarations: &normalized.declarations,
        })
        .expect("typed governance IR must serialize")
    }

    pub fn semantic_hash(&self) -> String {
        format!("sha256:{}", sha256_digest(self.canonical_json().as_bytes()))
    }

    pub fn canonical_pretty_json(&self) -> String {
        let mut normalized = self.clone();
        normalized.normalize();
        for declaration in &mut normalized.declarations {
            declaration.detach_source();
        }
        serde_json::to_string_pretty(&CanonicalEnvelope {
            schema_version: &normalized.schema_version,
            module: &normalized.module,
            declarations: &normalized.declarations,
        })
        .unwrap()
            + "\n"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aipl_types::{Effect, Policy, SourcePosition};

    fn policy(source_id: &str, offset: usize) -> Declaration {
        Declaration::Policy(Policy {
            data_classes: Vec::new(),
            id: "invoice".into(),
            version: "1.0.0".into(),
            default_effect: Effect::Forbid,
            authority: None,
            rules: vec![],
            evidence: vec![],
            source_map: SourceMap {
                source_id: source_id.into(),
                start: SourcePosition {
                    offset,
                    line: 1,
                    column: 1,
                },
                end: SourcePosition {
                    offset: offset + 10,
                    line: 1,
                    column: 11,
                },
            },
        })
    }

    #[test]
    fn semantic_hash_ignores_source_location_and_compatibility() {
        let mut first = GovernanceIr {
            schema_version: GOVERNANCE_IR_VERSION.into(),
            module: "sample".into(),
            declarations: vec![policy("a", 0)],
            compatibility: None,
        };
        let mut second = first.clone();
        second.declarations = vec![policy("b", 99)];
        second.compatibility = Some(CompatibilityNamespace {
            namespace: "aipl.v1".into(),
            source_sha256: "different".into(),
            preserved_source: "source".into(),
            legacy_fields: vec![],
            dispositions: vec![],
            ambiguities: vec![],
        });
        assert_eq!(first.semantic_hash(), second.semantic_hash());
        first.module = "changed".into();
        assert_ne!(first.semantic_hash(), second.semantic_hash());
    }

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_digest(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
