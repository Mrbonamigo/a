use std::collections::{BTreeMap, BTreeSet, VecDeque};

use aipl_ir::sha256_digest;
use aipl_types::UnitValue;
use aipl_types::pattern::pattern_covers;
use serde::{Deserialize, Serialize};

pub mod signing;

pub use signing::{
    ALG_ECDSA_P384_SHA384, ALG_ML_DSA_65, AuthoritySigner, AuthorityTrustStore,
    CHARTER_SIGNATURE_DOMAIN, CharterSignature, DELEGATION_GRANT_SIGNATURE_DOMAIN,
    REVOCATION_SIGNATURE_DOMAIN, TrustedAuthorityKey, charter_signing_message,
    delegation_grant_signing_message, detached_signing_message, mldsa65_sign_raw,
    mldsa65_verify_raw, revocation_signing_message, verify_charter_signatures,
    verify_delegation_grant_signatures, verify_detached_signatures, verify_revocation_signatures,
};

pub const AUTHORITY_PROTOCOL_VERSION: &str = "aipc.authority.v2";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    Human,
    Workload,
    Service,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrincipalIdentity {
    pub id: String,
    pub kind: PrincipalKind,
    pub provider: String,
    pub subject: String,
    pub active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CharterStatus {
    Draft,
    Active,
    Suspended,
    Revoked,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorityBudget {
    pub id: String,
    pub limit: UnitValue,
    pub window_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrityAttestation {
    pub scheme: String,
    pub issuer_id: String,
    pub payload_sha256: String,
    pub issued_at_epoch: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CharterDraft {
    pub id: String,
    pub version: String,
    pub principal: PrincipalIdentity,
    pub owner_id: Option<String>,
    pub sponsor_id: Option<String>,
    pub purpose: Option<String>,
    pub capabilities: Vec<String>,
    pub prohibitions: Vec<String>,
    pub budgets: Vec<AuthorityBudget>,
    pub parent_charter_id: Option<String>,
    pub delegated_by: Option<String>,
    pub issued_at_epoch: i64,
    pub expires_at_epoch: i64,
    /// Signed principal attributes readable from AIPL conditions as `principal.*`.
    /// Omitted from the canonical form when empty, so v2 Charter digests are unchanged.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CharterEnvelope {
    pub schema_version: String,
    #[serde(flatten)]
    pub draft: CharterDraft,
    pub status: CharterStatus,
    pub content_sha256: String,
    /// Integrity digest only. It does not prove who issued the Charter; see `signatures`.
    pub attestation: IntegrityAttestation,
    /// Authority signatures. Required by `verify_charter`; checked against the Constitution's trust store.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<CharterSignature>,
}

impl CharterEnvelope {
    pub fn issue(draft: CharterDraft, issuer_id: &str) -> Result<Self, AuthorityError> {
        let content_sha256 = charter_digest(&draft)?;
        Ok(Self {
            schema_version: AUTHORITY_PROTOCOL_VERSION.into(),
            attestation: IntegrityAttestation {
                scheme: "sha256-attestation-v1".into(),
                issuer_id: issuer_id.into(),
                payload_sha256: content_sha256.clone(),
                issued_at_epoch: draft.issued_at_epoch,
            },
            draft,
            status: CharterStatus::Active,
            content_sha256,
            signatures: Vec::new(),
        })
    }

    /// Issues a Charter and signs it with the authority's key in one step.
    pub fn issue_signed(
        draft: CharterDraft,
        signer: &AuthoritySigner,
    ) -> Result<Self, AuthorityError> {
        let mut charter = Self::issue(draft, signer.issuer_id())?;
        charter.add_signature(signer)?;
        Ok(charter)
    }

    /// Adds (or replaces) this signer's signature. Call again after any change to the draft.
    pub fn add_signature(&mut self, signer: &AuthoritySigner) -> Result<(), AuthorityError> {
        let signature = signer.sign(self)?;
        self.signatures.retain(|existing| {
            !(existing.key_id == signature.key_id && existing.alg == signature.alg)
        });
        self.signatures.push(signature);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityDisposition {
    Permit,
    Quarantine,
    Forbid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorityIssue {
    pub code: String,
    pub field: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationResult {
    pub charter_id: String,
    pub disposition: AuthorityDisposition,
    pub verifiable: bool,
    pub issues: Vec<AuthorityIssue>,
    pub effective_capabilities: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConstitutionAuthorityPolicy {
    pub missing_owner: AuthorityDisposition,
    pub missing_purpose: AuthorityDisposition,
    pub missing_sponsor: AuthorityDisposition,
    pub max_delegation_depth: usize,
    /// Public keys allowed to issue Charters. Empty means no Charter verifies (fail closed).
    #[serde(default)]
    pub trusted_authorities: AuthorityTrustStore,
}

impl Default for ConstitutionAuthorityPolicy {
    fn default() -> Self {
        Self {
            missing_owner: AuthorityDisposition::Quarantine,
            missing_purpose: AuthorityDisposition::Forbid,
            missing_sponsor: AuthorityDisposition::Quarantine,
            max_delegation_depth: 8,
            trusted_authorities: AuthorityTrustStore::default(),
        }
    }
}

pub fn verify_charter(
    charter: &CharterEnvelope,
    parent: Option<&CharterEnvelope>,
    now_epoch: i64,
    constitution: &ConstitutionAuthorityPolicy,
) -> VerificationResult {
    verify_charter_inner(charter, parent, now_epoch, constitution, true)
}

fn verify_charter_inner(
    charter: &CharterEnvelope,
    parent: Option<&CharterEnvelope>,
    now_epoch: i64,
    constitution: &ConstitutionAuthorityPolicy,
    require_authority_signature: bool,
) -> VerificationResult {
    let mut issues = Vec::new();
    let mut disposition = AuthorityDisposition::Permit;
    if charter.schema_version != AUTHORITY_PROTOCOL_VERSION {
        forbid(
            &mut disposition,
            &mut issues,
            "AIPC-AUTH-0001",
            "schemaVersion",
            "unsupported authority protocol",
        );
    }
    if charter.draft.owner_id.as_deref().is_none_or(str::is_empty) {
        apply(
            &mut disposition,
            constitution.missing_owner,
            &mut issues,
            "AIPC-AUTH-OWNER-REQUIRED",
            "ownerId",
            "owner is required by the Constitution",
        );
    }
    if charter
        .draft
        .sponsor_id
        .as_deref()
        .is_none_or(str::is_empty)
    {
        apply(
            &mut disposition,
            constitution.missing_sponsor,
            &mut issues,
            "AIPC-AUTH-SPONSOR-REQUIRED",
            "sponsorId",
            "sponsor is required by the Constitution",
        );
    }
    if charter.draft.purpose.as_deref().is_none_or(str::is_empty) {
        apply(
            &mut disposition,
            constitution.missing_purpose,
            &mut issues,
            "AIPC-AUTH-PURPOSE-REQUIRED",
            "purpose",
            "purpose is required by the Constitution",
        );
    }
    if !charter.draft.principal.active || charter.status != CharterStatus::Active {
        forbid(
            &mut disposition,
            &mut issues,
            "AIPC-AUTH-INACTIVE",
            "status",
            "principal and Charter must both be active",
        );
    }
    if now_epoch < charter.draft.issued_at_epoch || now_epoch >= charter.draft.expires_at_epoch {
        forbid(
            &mut disposition,
            &mut issues,
            "AIPC-AUTH-EXPIRED",
            "expiresAtEpoch",
            "Charter is outside its validity window",
        );
    }
    let expected = charter_digest(&charter.draft).unwrap_or_default();
    if expected != charter.content_sha256
        || charter.attestation.payload_sha256 != charter.content_sha256
        || charter.attestation.scheme != "sha256-attestation-v1"
    {
        forbid(
            &mut disposition,
            &mut issues,
            "AIPC-AUTH-INTEGRITY",
            "attestation",
            "Charter integrity attestation does not verify",
        );
    }
    if require_authority_signature {
        if let Err(reason) = verify_charter_signatures(charter, &constitution.trusted_authorities) {
            forbid(
                &mut disposition,
                &mut issues,
                "AIPC-AUTH-SIGNATURE",
                "signatures",
                &format!("Charter authenticity does not verify: {reason}"),
            );
        }
    }
    if let Some(overlap) = charter.draft.prohibitions.iter().find(|prohibition| {
        charter
            .draft
            .capabilities
            .iter()
            .any(|capability| capability == *prohibition)
    }) {
        forbid(
            &mut disposition,
            &mut issues,
            "AIPC-AUTH-CONTRADICTION",
            "capabilities",
            &format!("{overlap} is both allowed and prohibited"),
        );
    }
    match (charter.draft.parent_charter_id.as_deref(), parent) {
        (Some(parent_id), Some(parent)) if parent.draft.id == parent_id => {
            enforce_non_amplification(charter, parent, &mut disposition, &mut issues);
        }
        (Some(_), _) => forbid(
            &mut disposition,
            &mut issues,
            "AIPC-AUTH-PARENT-MISSING",
            "parentCharterId",
            "delegated Charter parent cannot be verified",
        ),
        (None, Some(_)) => forbid(
            &mut disposition,
            &mut issues,
            "AIPC-AUTH-PARENT-UNDECLARED",
            "parentCharterId",
            "parent supplied for a root Charter",
        ),
        (None, None) => {}
    }
    VerificationResult {
        charter_id: charter.draft.id.clone(),
        verifiable: disposition == AuthorityDisposition::Permit && issues.is_empty(),
        disposition,
        issues,
        effective_capabilities: charter.draft.capabilities.clone(),
    }
}

pub fn verify_charter_chain(
    charter: &CharterEnvelope,
    ancestors: &[CharterEnvelope],
    now_epoch: i64,
    constitution: &ConstitutionAuthorityPolicy,
) -> VerificationResult {
    let direct_parent = ancestors.first();
    let mut result = verify_charter(charter, direct_parent, now_epoch, constitution);
    let mut seen = BTreeSet::from([charter.draft.id.clone()]);
    let mut current = charter;
    for (depth, ancestor) in ancestors.iter().enumerate() {
        if depth + 1 > constitution.max_delegation_depth {
            forbid(
                &mut result.disposition,
                &mut result.issues,
                "AIPC-AUTH-DELEGATION-DEPTH",
                "parentCharterId",
                "delegation chain exceeds the constitutional maximum depth",
            );
            break;
        }
        if current.draft.parent_charter_id.as_deref() != Some(ancestor.draft.id.as_str()) {
            forbid(
                &mut result.disposition,
                &mut result.issues,
                "AIPC-AUTH-DELEGATION-CHAIN-BROKEN",
                "parentCharterId",
                "delegation chain does not resolve to the declared parent",
            );
            break;
        }
        if !seen.insert(ancestor.draft.id.clone()) {
            forbid(
                &mut result.disposition,
                &mut result.issues,
                "AIPC-AUTH-DELEGATION-CYCLE",
                "parentCharterId",
                "delegation chain contains a cycle",
            );
            break;
        }
        let ancestor_parent = ancestors.get(depth + 1);
        let ancestor_result = verify_charter(ancestor, ancestor_parent, now_epoch, constitution);
        if !ancestor_result.verifiable {
            result.disposition = result.disposition.max(ancestor_result.disposition);
            result.issues.extend(ancestor_result.issues);
        }
        current = ancestor;
    }
    if current.draft.parent_charter_id.is_some()
        && ancestors.len() <= constitution.max_delegation_depth
        && !result
            .issues
            .iter()
            .any(|issue| issue.code == "AIPC-AUTH-DELEGATION-CYCLE")
    {
        forbid(
            &mut result.disposition,
            &mut result.issues,
            "AIPC-AUTH-DELEGATION-CHAIN-INCOMPLETE",
            "parentCharterId",
            "delegation chain ends before a root Charter",
        );
    }
    result.verifiable =
        result.disposition == AuthorityDisposition::Permit && result.issues.is_empty();
    result
}

fn enforce_non_amplification(
    child: &CharterEnvelope,
    parent: &CharterEnvelope,
    disposition: &mut AuthorityDisposition,
    issues: &mut Vec<AuthorityIssue>,
) {
    for capability in &child.draft.capabilities {
        if !parent
            .draft
            .capabilities
            .iter()
            .any(|granted| pattern_covers(granted, capability))
        {
            forbid(
                disposition,
                issues,
                "AIPC-AUTH-DELEGATION-AMPLIFICATION",
                "capabilities",
                &format!("delegated capability {capability} exceeds delegator authority"),
            );
        }
    }
    for prohibition in &parent.draft.prohibitions {
        // A child may restate a parent prohibition more broadly, never drop or narrow it.
        if !child
            .draft
            .prohibitions
            .iter()
            .any(|kept| pattern_covers(kept, prohibition))
        {
            forbid(
                disposition,
                issues,
                "AIPC-AUTH-PROHIBITION-REMOVED",
                "prohibitions",
                &format!("delegation removed prohibition {prohibition}"),
            );
        }
    }
    if child.draft.expires_at_epoch > parent.draft.expires_at_epoch {
        forbid(
            disposition,
            issues,
            "AIPC-AUTH-EXPIRY-AMPLIFICATION",
            "expiresAtEpoch",
            "delegation outlives its parent",
        );
    }
    if child.draft.delegated_by.as_deref() != Some(parent.draft.principal.id.as_str()) {
        forbid(
            disposition,
            issues,
            "AIPC-AUTH-DELEGATOR-MISMATCH",
            "delegatedBy",
            "delegator does not match parent principal",
        );
    }
    for child_budget in &child.draft.budgets {
        let parent_budget = parent
            .draft
            .budgets
            .iter()
            .find(|item| item.id == child_budget.id);
        if parent_budget.is_none_or(|parent_budget| !budget_within(child_budget, parent_budget)) {
            forbid(
                disposition,
                issues,
                "AIPC-AUTH-BUDGET-AMPLIFICATION",
                "budgets",
                &format!(
                    "budget {} exceeds or is absent from parent",
                    child_budget.id
                ),
            );
        }
    }
}

fn budget_within(child: &AuthorityBudget, parent: &AuthorityBudget) -> bool {
    if child.window_seconds < parent.window_seconds {
        return false;
    }
    match (&child.limit, &parent.limit) {
        (UnitValue::DurationSeconds(a), UnitValue::DurationSeconds(b)) => a <= b,
        (UnitValue::RatioBasisPoints(a), UnitValue::RatioBasisPoints(b)) => a <= b,
        (UnitValue::Count(a), UnitValue::Count(b)) => a <= b,
        (UnitValue::Bytes(a), UnitValue::Bytes(b)) => a <= b,
        (
            UnitValue::CurrencyMinorUnits {
                currency: ac,
                amount: a,
            },
            UnitValue::CurrencyMinorUnits {
                currency: bc,
                amount: b,
            },
        ) => ac == bc && a <= b,
        _ => false,
    }
}

/// SHA-256 of the canonical draft bytes, as stored in `content_sha256`. Integrity only.
pub fn charter_content_digest(draft: &CharterDraft) -> Result<String, AuthorityError> {
    charter_digest(draft)
}

fn charter_digest(draft: &CharterDraft) -> Result<String, AuthorityError> {
    serde_json::to_vec(draft)
        .map(|payload| sha256_digest(&payload))
        .map_err(|error| AuthorityError::Serialization(error.to_string()))
}

fn apply(
    current: &mut AuthorityDisposition,
    requested: AuthorityDisposition,
    issues: &mut Vec<AuthorityIssue>,
    code: &str,
    field: &str,
    detail: &str,
) {
    *current = (*current).max(requested);
    issues.push(AuthorityIssue {
        code: code.into(),
        field: field.into(),
        detail: detail.into(),
    });
}

fn forbid(
    current: &mut AuthorityDisposition,
    issues: &mut Vec<AuthorityIssue>,
    code: &str,
    field: &str,
    detail: &str,
) {
    apply(
        current,
        AuthorityDisposition::Forbid,
        issues,
        code,
        field,
        detail,
    );
}

impl Ord for AuthorityDisposition {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        rank(*self).cmp(&rank(*other))
    }
}

impl PartialOrd for AuthorityDisposition {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn rank(value: AuthorityDisposition) -> u8 {
    match value {
        AuthorityDisposition::Permit => 0,
        AuthorityDisposition::Quarantine => 1,
        AuthorityDisposition::Forbid => 2,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DelegationGrant {
    pub id: String,
    pub delegator_id: String,
    pub delegate_id: String,
    pub capabilities: Vec<String>,
    pub issued_at_epoch: i64,
    pub expires_at_epoch: i64,
    pub revoked_at_epoch: Option<i64>,
    /// Authority signatures. Required by `verify_grant`; checked against the Constitution's trust store.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<CharterSignature>,
}

impl DelegationGrant {
    /// Signs (or re-signs) this DelegationGrant with the delegator's authority key.
    pub fn sign(&mut self, signer: &AuthoritySigner) -> Result<(), AuthorityError> {
        let signature = signer.sign_delegation_grant(self)?;
        self.signatures.retain(|existing| {
            !(existing.key_id == signature.key_id && existing.alg == signature.alg)
        });
        self.signatures.push(signature);
        Ok(())
    }
}

pub fn verify_grant(
    grant: &DelegationGrant,
    delegator: &CharterEnvelope,
    now_epoch: i64,
    constitution: &ConstitutionAuthorityPolicy,
) -> VerificationResult {
    let synthetic = CharterEnvelope::issue(
        CharterDraft {
            id: grant.id.clone(),
            version: "grant-v1".into(),
            principal: PrincipalIdentity {
                id: grant.delegate_id.clone(),
                kind: PrincipalKind::Workload,
                provider: "delegation".into(),
                subject: grant.delegate_id.clone(),
                active: true,
            },
            owner_id: delegator.draft.owner_id.clone(),
            sponsor_id: delegator.draft.sponsor_id.clone(),
            purpose: delegator.draft.purpose.clone(),
            capabilities: grant.capabilities.clone(),
            prohibitions: delegator.draft.prohibitions.clone(),
            budgets: vec![],
            parent_charter_id: Some(delegator.draft.id.clone()),
            delegated_by: Some(grant.delegator_id.clone()),
            issued_at_epoch: grant.issued_at_epoch,
            expires_at_epoch: grant.expires_at_epoch,
            attributes: Default::default(),
        },
        &grant.delegator_id,
    )
    .expect("grant serialization");
    let mut result =
        verify_charter_inner(&synthetic, Some(delegator), now_epoch, constitution, false);
    let expected_delegator_digest = charter_digest(&delegator.draft).unwrap_or_default();
    if expected_delegator_digest != delegator.content_sha256
        || delegator.attestation.payload_sha256 != delegator.content_sha256
        || delegator.attestation.scheme != "sha256-attestation-v1"
    {
        forbid(
            &mut result.disposition,
            &mut result.issues,
            "AIPC-AUTH-INTEGRITY",
            "attestation",
            "delegator Charter integrity attestation does not verify",
        );
    }
    if let Err(reason) = verify_charter_signatures(delegator, &constitution.trusted_authorities) {
        forbid(
            &mut result.disposition,
            &mut result.issues,
            "AIPC-AUTH-SIGNATURE",
            "signatures",
            &format!("delegator Charter authenticity does not verify: {reason}"),
        );
    }
    if let Err(reason) =
        verify_delegation_grant_signatures(grant, &constitution.trusted_authorities)
    {
        forbid(
            &mut result.disposition,
            &mut result.issues,
            "AIPC-AUTH-GRANT-SIGNATURE",
            "signatures",
            &format!("DelegationGrant authenticity does not verify: {reason}"),
        );
    }
    if grant
        .revoked_at_epoch
        .is_some_and(|revoked| revoked <= now_epoch)
    {
        forbid(
            &mut result.disposition,
            &mut result.issues,
            "AIPC-AUTH-REVOKED",
            "revokedAtEpoch",
            "delegation grant has been revoked",
        );
    }
    result.verifiable =
        result.disposition == AuthorityDisposition::Permit && result.issues.is_empty();
    result
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityEdgeKind {
    Owns,
    Sponsors,
    Delegates,
    ReachesConsequence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorityEdge {
    pub from: String,
    pub to: String,
    pub kind: AuthorityEdgeKind,
    pub capability: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorityGraph {
    pub schema_version: String,
    pub nodes: Vec<String>,
    pub edges: Vec<AuthorityEdge>,
}

impl AuthorityGraph {
    pub fn build(
        charters: &[CharterEnvelope],
        consequences: &BTreeMap<String, Vec<String>>,
    ) -> Self {
        let mut nodes = BTreeSet::new();
        let mut edges = Vec::new();
        for charter in charters {
            let principal = charter.draft.principal.id.clone();
            nodes.insert(principal.clone());
            if let Some(owner) = &charter.draft.owner_id {
                nodes.insert(owner.clone());
                edges.push(AuthorityEdge {
                    from: owner.clone(),
                    to: principal.clone(),
                    kind: AuthorityEdgeKind::Owns,
                    capability: None,
                });
            }
            if let Some(sponsor) = &charter.draft.sponsor_id {
                nodes.insert(sponsor.clone());
                edges.push(AuthorityEdge {
                    from: sponsor.clone(),
                    to: principal.clone(),
                    kind: AuthorityEdgeKind::Sponsors,
                    capability: None,
                });
            }
            if let Some(delegator) = &charter.draft.delegated_by {
                nodes.insert(delegator.clone());
                edges.push(AuthorityEdge {
                    from: delegator.clone(),
                    to: principal.clone(),
                    kind: AuthorityEdgeKind::Delegates,
                    capability: None,
                });
            }
            for capability in &charter.draft.capabilities {
                for consequence in consequences.get(capability).into_iter().flatten() {
                    nodes.insert(consequence.clone());
                    edges.push(AuthorityEdge {
                        from: principal.clone(),
                        to: consequence.clone(),
                        kind: AuthorityEdgeKind::ReachesConsequence,
                        capability: Some(capability.clone()),
                    });
                }
            }
        }
        edges.sort_by(|a, b| (&a.from, &a.to, &a.capability).cmp(&(&b.from, &b.to, &b.capability)));
        Self {
            schema_version: "aipc.authority-graph.v2".into(),
            nodes: nodes.into_iter().collect(),
            edges,
        }
    }

    pub fn paths_from(&self, origin: &str) -> Vec<Vec<String>> {
        let mut paths = Vec::new();
        let mut queue = VecDeque::from([vec![origin.to_owned()]]);
        while let Some(path) = queue.pop_front() {
            let tail = path.last().expect("path is non-empty");
            let mut extended = false;
            for edge in self.edges.iter().filter(|edge| &edge.from == tail) {
                if !path.contains(&edge.to) {
                    let mut next = path.clone();
                    next.push(edge.to.clone());
                    queue.push_back(next);
                    extended = true;
                }
            }
            if !extended && path.len() > 1 {
                paths.push(path);
            }
        }
        paths.sort();
        paths
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevocationRecord {
    pub id: String,
    pub subject_id: String,
    pub issuer_id: String,
    pub reason: String,
    pub issued_at_epoch: i64,
    pub effective_at_epoch: i64,
    /// Authority signatures. Required by `apply_revocation`; checked against the trust store.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<CharterSignature>,
}

impl RevocationRecord {
    /// Signs (or re-signs) this RevocationRecord with the issuer's authority key.
    pub fn sign(&mut self, signer: &AuthoritySigner) -> Result<(), AuthorityError> {
        let signature = signer.sign_revocation(self)?;
        self.signatures.retain(|existing| {
            !(existing.key_id == signature.key_id && existing.alg == signature.alg)
        });
        self.signatures.push(signature);
        Ok(())
    }
}

pub fn apply_revocation(
    charter: &mut CharterEnvelope,
    revocation: &RevocationRecord,
    now_epoch: i64,
    trust: &AuthorityTrustStore,
) -> Result<(), AuthorityError> {
    if let Err(reason) = verify_revocation_signatures(revocation, trust) {
        return Err(AuthorityError::Contract(format!(
            "revocation authenticity does not verify: {reason}"
        )));
    }
    if revocation.subject_id != charter.draft.id
        && revocation.subject_id != charter.draft.principal.id
    {
        return Err(AuthorityError::Contract(
            "revocation subject does not match Charter or principal".into(),
        ));
    }
    if revocation.effective_at_epoch <= now_epoch {
        charter.status = CharterStatus::Revoked;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityAdapterContract {
    pub schema_version: String,
    pub id: String,
    pub protocol: String,
    pub required_claims: Vec<String>,
    pub trust_boundary: String,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorityError {
    Serialization(String),
    Contract(String),
}

impl std::fmt::Display for AuthorityError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Serialization(value) => write!(formatter, "serialization error: {value}"),
            Self::Contract(value) => write!(formatter, "contract error: {value}"),
        }
    }
}

impl std::error::Error for AuthorityError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn signers() -> [AuthoritySigner; 2] {
        [
            AuthoritySigner::ecdsa_p384("test-authority-key", "issuer", &[7u8; 48]).unwrap(),
            AuthoritySigner::ml_dsa_65("test-authority-key", "issuer", &[7u8; 32]).unwrap(),
        ]
    }

    fn signer() -> AuthoritySigner {
        AuthoritySigner::ecdsa_p384("test-authority-key", "issuer", &[7u8; 48]).unwrap()
    }

    fn sign_charter(charter: &mut CharterEnvelope, signers: &[AuthoritySigner]) {
        for s in signers {
            charter.add_signature(s).unwrap();
        }
    }

    fn issue_signed_hybrid(draft: CharterDraft, signers: &[AuthoritySigner]) -> CharterEnvelope {
        let mut charter = CharterEnvelope::issue(draft, signers[0].issuer_id()).unwrap();
        sign_charter(&mut charter, signers);
        charter
    }

    fn constitution() -> ConstitutionAuthorityPolicy {
        let pair = signers();
        ConstitutionAuthorityPolicy {
            trusted_authorities: AuthorityTrustStore::default()
                .with_keys(pair.iter().map(AuthoritySigner::trusted_key)),
            ..ConstitutionAuthorityPolicy::default()
        }
    }

    fn root() -> CharterEnvelope {
        issue_signed_hybrid(
            CharterDraft {
                id: "root".into(),
                version: "1".into(),
                principal: PrincipalIdentity {
                    id: "delegator".into(),
                    kind: PrincipalKind::Workload,
                    provider: "local".into(),
                    subject: "delegator".into(),
                    active: true,
                },
                owner_id: Some("owner".into()),
                sponsor_id: Some("sponsor".into()),
                purpose: Some("Review records".into()),
                capabilities: vec!["read".into(), "draft".into()],
                prohibitions: vec!["send".into()],
                budgets: vec![AuthorityBudget {
                    id: "calls".into(),
                    limit: UnitValue::Count(100),
                    window_seconds: 3600,
                }],
                parent_charter_id: None,
                delegated_by: None,
                issued_at_epoch: 100,
                expires_at_epoch: 1000,
                attributes: Default::default(),
            },
            &signers(),
        )
    }

    #[test]
    fn issued_charter_is_machine_verifiable() {
        let result = verify_charter(&root(), None, 500, &constitution());
        assert!(result.verifiable);
    }

    #[test]
    fn missing_owner_and_purpose_are_enforced_not_warned() {
        let mut charter = root();
        charter.draft.owner_id = None;
        charter.draft.purpose = None;
        charter.content_sha256 = charter_digest(&charter.draft).unwrap();
        charter.attestation.payload_sha256 = charter.content_sha256.clone();
        sign_charter(&mut charter, &signers());
        let result = verify_charter(&charter, None, 500, &constitution());
        assert_eq!(result.disposition, AuthorityDisposition::Forbid);
        assert!(
            result
                .issues
                .iter()
                .all(|issue| issue.code != "AIPC-AUTH-SIGNATURE")
        );
        assert!(!result.verifiable);
    }

    fn delegator_signers() -> [AuthoritySigner; 2] {
        [
            AuthoritySigner::ecdsa_p384("test-delegator-key", "delegator", &[13u8; 48]).unwrap(),
            AuthoritySigner::ml_dsa_65("test-delegator-key", "delegator", &[13u8; 32]).unwrap(),
        ]
    }

    fn delegator_signer() -> AuthoritySigner {
        AuthoritySigner::ecdsa_p384("test-delegator-key", "delegator", &[13u8; 48]).unwrap()
    }

    fn sign_grant(grant: &mut DelegationGrant, signers: &[AuthoritySigner]) {
        for s in signers {
            grant.sign(s).unwrap();
        }
    }

    fn grant_constitution() -> ConstitutionAuthorityPolicy {
        let mut policy = constitution();
        policy.trusted_authorities = policy
            .trusted_authorities
            .with_keys(delegator_signers().iter().map(AuthoritySigner::trusted_key));
        policy
    }

    #[test]
    fn delegated_capability_amplification_is_forbidden() {
        let parent = root();
        let mut grant = DelegationGrant {
            id: "grant".into(),
            delegator_id: "delegator".into(),
            delegate_id: "child".into(),
            capabilities: vec!["execute".into()],
            issued_at_epoch: 200,
            expires_at_epoch: 900,
            revoked_at_epoch: None,
            signatures: vec![],
        };
        sign_grant(&mut grant, &delegator_signers());
        let result = verify_grant(&grant, &parent, 500, &grant_constitution());
        assert_eq!(result.disposition, AuthorityDisposition::Forbid);
        assert!(
            result
                .issues
                .iter()
                .any(|issue| issue.code == "AIPC-AUTH-DELEGATION-AMPLIFICATION")
        );
    }

    #[test]
    fn revoked_grant_is_forbidden() {
        let parent = root();
        let mut grant = DelegationGrant {
            id: "grant".into(),
            delegator_id: "delegator".into(),
            delegate_id: "child".into(),
            capabilities: vec!["read".into()],
            issued_at_epoch: 200,
            expires_at_epoch: 900,
            revoked_at_epoch: Some(400),
            signatures: vec![],
        };
        sign_grant(&mut grant, &delegator_signers());
        assert_eq!(
            verify_grant(&grant, &parent, 500, &grant_constitution()).disposition,
            AuthorityDisposition::Forbid
        );
    }

    #[test]
    fn authority_graph_exposes_consequence_paths() {
        let graph = AuthorityGraph::build(
            &[root()],
            &BTreeMap::from([("read".into(), vec!["customer-data".into()])]),
        );
        assert!(
            graph
                .paths_from("owner")
                .iter()
                .any(|path| path == &vec!["owner", "delegator", "customer-data"])
        );
    }

    #[test]
    fn delegation_chain_cycle_is_forbidden() {
        let mut parent = root();
        parent.draft.parent_charter_id = Some("child".into());
        parent.draft.delegated_by = Some("child-agent".into());
        parent.content_sha256 = charter_digest(&parent.draft).unwrap();
        parent.attestation.payload_sha256 = parent.content_sha256.clone();
        sign_charter(&mut parent, &signers());
        let child = issue_signed_hybrid(
            CharterDraft {
                id: "child".into(),
                version: "1".into(),
                principal: PrincipalIdentity {
                    id: "child-agent".into(),
                    kind: PrincipalKind::Workload,
                    provider: "local".into(),
                    subject: "child-agent".into(),
                    active: true,
                },
                owner_id: Some("owner".into()),
                sponsor_id: Some("sponsor".into()),
                purpose: Some("Narrow delegated read".into()),
                capabilities: vec!["read".into()],
                prohibitions: vec!["send".into()],
                budgets: vec![],
                parent_charter_id: Some("root".into()),
                delegated_by: Some("delegator".into()),
                issued_at_epoch: 200,
                expires_at_epoch: 900,
                attributes: Default::default(),
            },
            &signers(),
        );
        let result = verify_charter_chain(&child, &[parent, child.clone()], 500, &constitution());
        assert_eq!(result.disposition, AuthorityDisposition::Forbid);
        assert!(
            result
                .issues
                .iter()
                .any(|issue| issue.code == "AIPC-AUTH-DELEGATION-CYCLE")
        );
    }

    fn has_issue(result: &VerificationResult, code: &str) -> bool {
        result.issues.iter().any(|issue| issue.code == code)
    }

    #[test]
    fn forged_charter_with_recomputed_hash_fails_authenticity() {
        let mut forged = root();
        forged.draft.capabilities.push("send".into());
        forged.draft.prohibitions.clear();
        forged.content_sha256 = charter_digest(&forged.draft).unwrap();
        forged.attestation.payload_sha256 = forged.content_sha256.clone();
        let result = verify_charter(&forged, None, 500, &constitution());
        assert!(!result.verifiable);
        assert!(has_issue(&result, "AIPC-AUTH-SIGNATURE"));
        assert!(
            !has_issue(&result, "AIPC-AUTH-INTEGRITY"),
            "hash is consistent; only the signature catches it"
        );
    }

    #[test]
    fn unsigned_charter_is_refused() {
        let unsigned = CharterEnvelope::issue(root().draft, "issuer").unwrap();
        let result = verify_charter(&unsigned, None, 500, &constitution());
        assert!(has_issue(&result, "AIPC-AUTH-SIGNATURE"));
    }

    #[test]
    fn constitution_without_trusted_keys_refuses_everything() {
        let result = verify_charter(&root(), None, 500, &ConstitutionAuthorityPolicy::default());
        assert!(!result.verifiable);
        assert!(has_issue(&result, "AIPC-AUTH-SIGNATURE"));
    }

    #[test]
    fn signature_from_untrusted_key_is_refused() {
        let rogue =
            AuthoritySigner::ecdsa_p384("test-authority-key", "issuer", &[9u8; 48]).unwrap();
        let charter = CharterEnvelope::issue_signed(root().draft, &rogue).unwrap();
        let result = verify_charter(&charter, None, 500, &constitution());
        assert!(has_issue(&result, "AIPC-AUTH-SIGNATURE"));
    }

    #[test]
    fn trusted_key_of_another_issuer_cannot_vouch_for_this_issuer() {
        let other = AuthoritySigner::ecdsa_p384("other-key", "other-issuer", &[11u8; 48]).unwrap();
        let mut charter = CharterEnvelope::issue_signed(root().draft, &other).unwrap();
        charter.attestation.issuer_id = "issuer".into();
        let trust = ConstitutionAuthorityPolicy {
            trusted_authorities: AuthorityTrustStore::default()
                .with_key(signer().trusted_key())
                .with_key(other.trusted_key()),
            ..ConstitutionAuthorityPolicy::default()
        };
        let result = verify_charter(&charter, None, 500, &trust);
        assert!(has_issue(&result, "AIPC-AUTH-SIGNATURE"));
        assert!(
            other.sign(&charter).is_err(),
            "a signer refuses to sign for a different issuer"
        );
    }

    #[test]
    fn required_algorithms_are_an_and_not_an_or() {
        let mut trust = constitution();
        trust.trusted_authorities.required_algs =
            vec![ALG_ECDSA_P384_SHA384.into(), "slh-dsa-sha2-128s".into()];
        let result = verify_charter(&root(), None, 500, &trust);
        assert!(
            has_issue(&result, "AIPC-AUTH-SIGNATURE"),
            "missing the second required signature must fail closed"
        );
    }

    #[test]
    fn signature_is_deterministic_and_bound_to_key_id() {
        let charter = root();
        assert_eq!(
            signer().sign(&charter).unwrap(),
            signer().sign(&charter).unwrap()
        );
        let mut relabeled = charter.clone();
        relabeled.signatures[0].key_id = "another-key".into();
        let mut trust = constitution();
        let mut alias = signer().trusted_key();
        alias.key_id = "another-key".into();
        trust.trusted_authorities.keys.push(alias);
        let result = verify_charter(&relabeled, None, 500, &trust);
        assert!(
            has_issue(&result, "AIPC-AUTH-SIGNATURE"),
            "key id is inside the signed message"
        );
    }

    #[test]
    fn legacy_unsigned_json_still_parses_but_does_not_verify() {
        let mut value = serde_json::to_value(root()).unwrap();
        value.as_object_mut().unwrap().remove("signatures");
        let parsed: CharterEnvelope = serde_json::from_value(value).unwrap();
        assert!(parsed.signatures.is_empty());
        assert!(!verify_charter(&parsed, None, 500, &constitution()).verifiable);
    }

    #[test]
    fn trust_store_roundtrips_through_json_without_private_material() {
        let json = serde_json::to_string(&constitution().trusted_authorities).unwrap();
        let back: AuthorityTrustStore = serde_json::from_str(&json).unwrap();
        assert_eq!(back, constitution().trusted_authorities);
        assert!(json.contains("\"publicKey\""));
        assert!(
            !json.contains("0707070707"),
            "trust store must never contain the private scalar"
        );
    }

    #[test]
    fn signed_delegation_grant_verifies_and_canonicalizes_capabilities() {
        let parent = root();
        let mut grant = DelegationGrant {
            id: "grant-valid".into(),
            delegator_id: "delegator".into(),
            delegate_id: "child".into(),
            capabilities: vec!["draft".into(), "read".into()],
            issued_at_epoch: 200,
            expires_at_epoch: 900,
            revoked_at_epoch: None,
            signatures: vec![],
        };
        grant.sign(&delegator_signer()).unwrap();
        let mldsa_delegator =
            AuthoritySigner::ml_dsa_65("test-delegator-key", "delegator", &[13u8; 32]).unwrap();
        grant.sign(&mldsa_delegator).unwrap();
        let result = verify_grant(&grant, &parent, 500, &grant_constitution());
        assert!(result.verifiable);
        assert_eq!(result.disposition, AuthorityDisposition::Permit);

        // Stripping ML-DSA-65 signature fails closed under default hybrid AND policy.
        let mut downgraded = grant.clone();
        downgraded.signatures.retain(|sig| sig.alg != ALG_ML_DSA_65);
        assert!(!verify_grant(&downgraded, &parent, 500, &grant_constitution()).verifiable);

        let mut reversed = grant.clone();
        reversed.capabilities.reverse();
        assert!(verify_grant(&reversed, &parent, 500, &grant_constitution()).verifiable);
    }

    #[test]
    fn unsigned_or_forged_delegation_grant_is_forbidden() {
        let parent = root();
        let unsigned = DelegationGrant {
            id: "grant-unsigned".into(),
            delegator_id: "delegator".into(),
            delegate_id: "child".into(),
            capabilities: vec!["read".into()],
            issued_at_epoch: 200,
            expires_at_epoch: 900,
            revoked_at_epoch: None,
            signatures: vec![],
        };
        let unsigned_result = verify_grant(&unsigned, &parent, 500, &grant_constitution());
        assert_eq!(unsigned_result.disposition, AuthorityDisposition::Forbid);
        assert!(!unsigned_result.verifiable);
        assert!(has_issue(&unsigned_result, "AIPC-AUTH-GRANT-SIGNATURE"));

        let mut tampered = unsigned.clone();
        tampered.sign(&delegator_signer()).unwrap();
        tampered.delegate_id = "attacker".into();
        let tampered_result = verify_grant(&tampered, &parent, 500, &grant_constitution());
        assert_eq!(tampered_result.disposition, AuthorityDisposition::Forbid);
        assert!(has_issue(&tampered_result, "AIPC-AUTH-GRANT-SIGNATURE"));

        let wrong_issuer_signer = signer();
        assert!(
            wrong_issuer_signer
                .sign_delegation_grant(&unsigned)
                .is_err()
        );

        let mut impersonated = unsigned.clone();
        let forged_sig = signer().sign_delegation_grant(&DelegationGrant {
            delegator_id: "issuer".into(),
            ..unsigned
        });
        assert!(forged_sig.is_ok());
        impersonated.signatures.push(forged_sig.unwrap());
        let wrong_issuer_result = verify_grant(&impersonated, &parent, 500, &grant_constitution());
        assert_eq!(
            wrong_issuer_result.disposition,
            AuthorityDisposition::Forbid
        );
        assert!(has_issue(&wrong_issuer_result, "AIPC-AUTH-GRANT-SIGNATURE"));

        let mut multi_alg = grant_constitution();
        multi_alg.trusted_authorities.required_algs =
            vec![ALG_ECDSA_P384_SHA384.into(), "ml-dsa-65".into()];
        let mut single_signed = DelegationGrant {
            id: "grant-single".into(),
            delegator_id: "delegator".into(),
            delegate_id: "child".into(),
            capabilities: vec!["read".into()],
            issued_at_epoch: 200,
            expires_at_epoch: 900,
            revoked_at_epoch: None,
            signatures: vec![],
        };
        single_signed.sign(&delegator_signer()).unwrap();
        let and_result = verify_grant(&single_signed, &parent, 500, &multi_alg);
        assert_eq!(and_result.disposition, AuthorityDisposition::Forbid);
        assert!(has_issue(&and_result, "AIPC-AUTH-GRANT-SIGNATURE"));
    }

    #[test]
    fn grant_with_unsigned_delegator_charter_is_forbidden() {
        let mut unsigned_parent = root();
        unsigned_parent.signatures.clear();
        let mut grant = DelegationGrant {
            id: "grant-parent-unsigned".into(),
            delegator_id: "delegator".into(),
            delegate_id: "child".into(),
            capabilities: vec!["read".into()],
            issued_at_epoch: 200,
            expires_at_epoch: 900,
            revoked_at_epoch: None,
            signatures: vec![],
        };
        grant.sign(&delegator_signer()).unwrap();
        let mldsa_delegator =
            AuthoritySigner::ml_dsa_65("test-delegator-key", "delegator", &[13u8; 32]).unwrap();
        grant.sign(&mldsa_delegator).unwrap();
        let result = verify_grant(&grant, &unsigned_parent, 500, &grant_constitution());
        assert_eq!(result.disposition, AuthorityDisposition::Forbid);
        assert!(has_issue(&result, "AIPC-AUTH-SIGNATURE"));
    }

    /// Every signed message refuses line breaks, not only detached ones: a subject id that
    /// smuggles a `\nissuerId=` line could otherwise reuse a signature over other fields.
    #[test]
    fn signed_fields_with_line_breaks_are_neither_signed_nor_verified() {
        let record = RevocationRecord {
            id: "rev-1".into(),
            subject_id: "charter-a\nissuerId=issuer".into(),
            issuer_id: "issuer".into(),
            reason: "compromised key".into(),
            issued_at_epoch: 450,
            effective_at_epoch: 450,
            signatures: vec![],
        };
        assert!(revocation_signing_message(&record, "ml-dsa-65", "k").is_err());
        assert!(signer().sign_revocation(&record).is_err());
        let mut charter = root();
        charter.attestation.issuer_id = "issuer\r".into();
        assert!(charter_signing_message(&charter, "ml-dsa-65", "k").is_err());
    }

    #[test]
    fn revocation_requires_valid_signature_from_declared_issuer() {
        let mut charter = root();
        let mut unsigned = RevocationRecord {
            id: "rev-1".into(),
            subject_id: charter.draft.id.clone(),
            issuer_id: "issuer".into(),
            reason: "compromised key".into(),
            issued_at_epoch: 450,
            effective_at_epoch: 450,
            signatures: vec![],
        };
        let trust = constitution().trusted_authorities;
        assert!(apply_revocation(&mut charter, &unsigned, 500, &trust).is_err());
        assert_eq!(charter.status, CharterStatus::Active);

        let wrong_issuer = delegator_signer();
        assert!(wrong_issuer.sign_revocation(&unsigned).is_err());

        let mut wrong_record = unsigned.clone();
        wrong_record.issuer_id = "delegator".into();
        wrong_record.sign(&wrong_issuer).unwrap();
        let mut spoofed = unsigned.clone();
        spoofed.signatures = wrong_record.signatures;
        let combined_trust = grant_constitution().trusted_authorities;
        assert!(apply_revocation(&mut charter, &spoofed, 500, &combined_trust).is_err());
        assert_eq!(charter.status, CharterStatus::Active);

        for s in signers() {
            unsigned.sign(&s).unwrap();
        }
        let mut downgraded_rev = unsigned.clone();
        downgraded_rev
            .signatures
            .retain(|sig| sig.alg != ALG_ML_DSA_65);
        assert!(apply_revocation(&mut charter, &downgraded_rev, 500, &trust).is_err());
        assert_eq!(charter.status, CharterStatus::Active);

        let mut tampered = unsigned.clone();
        tampered.reason = "tampered reason".into();
        assert!(apply_revocation(&mut charter, &tampered, 500, &trust).is_err());
        assert_eq!(charter.status, CharterStatus::Active);

        apply_revocation(&mut charter, &unsigned, 500, &trust).unwrap();
        assert_eq!(charter.status, CharterStatus::Revoked);

        // Stripping ML-DSA-65 from a signed Charter must also fail closed by default.
        let mut downgraded_charter = root();
        downgraded_charter
            .signatures
            .retain(|sig| sig.alg != ALG_ML_DSA_65);
        let downgraded_result = verify_charter(&downgraded_charter, None, 500, &constitution());
        assert!(!downgraded_result.verifiable);
        assert!(has_issue(&downgraded_result, "AIPC-AUTH-SIGNATURE"));
    }

    #[test]
    fn charter_and_revocation_schemas_allow_ml_dsa_65() {
        let charter_schema: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../protocols/authority/v2/charter.schema.json"
        ))
        .unwrap();
        let charter_algs = charter_schema["$defs"]["signature"]["properties"]["alg"]["enum"]
            .as_array()
            .unwrap();
        assert!(charter_algs.iter().any(|item| item == "ecdsa-p384-sha384"));
        assert!(charter_algs.iter().any(|item| item == "ml-dsa-65"));

        let rev_schema: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../protocols/authority/v2/revocation.schema.json"
        ))
        .unwrap();
        let rev_algs = rev_schema["$defs"]["signature"]["properties"]["alg"]["enum"]
            .as_array()
            .unwrap();
        assert!(rev_algs.iter().any(|item| item == "ecdsa-p384-sha384"));
        assert!(rev_algs.iter().any(|item| item == "ml-dsa-65"));
    }

    #[test]
    fn revocation_schema_requires_non_empty_signatures() {
        let schema: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../protocols/authority/v2/revocation.schema.json"
        ))
        .unwrap();
        let required = schema["required"].as_array().unwrap();
        assert!(required.iter().any(|item| item == "signatures"));
        assert_eq!(schema["properties"]["signatures"]["minItems"], 1);
    }
}
