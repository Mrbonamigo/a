use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use aipl_types::Assurance;

pub const TELEMETRY_PROTOCOL_VERSION: &str = "aipc.governance-telemetry.v2";
pub const MEASURE_REPORT_VERSION: &str = "aipc.measure-report.v2";
pub const CORE_MEASURE_COUNT: usize = 13;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeasureId {
    AuthorityGap,
    DelegationAmplification,
    PurposeDrift,
    BypassSurface,
    ControlOrphan,
    ProofGap,
    EvidenceOrphan,
    ExceptionDebt,
    GovernanceDrift,
    RevocationLatency,
    AuthorityBlastRadius,
    RedressGap,
    AssuranceFreshness,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MeasureState {
    Verified,
    Degraded,
    Violated,
    Unknown,
    Stale,
    NotApplicable,
    Unproven,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalKind {
    AuthorityCapability,
    DelegationGrant,
    ActionPurposeTrace,
    EnforcementPath,
    ControlBinding,
    ClaimEvidence,
    EvidenceLink,
    ExceptionExposure,
    GovernanceHashChain,
    RevocationObservation,
    BlastRadiusObservation,
    RedressObservation,
    AssuranceEvidenceStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceClass {
    AuthorityService,
    DecisionRuntime,
    EnforcementGateway,
    EvidenceLedger,
    IndependentCollector,
    IncidentService,
    DeploymentAttestor,
    HumanRegistry,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GovernanceSignal {
    AuthorityCapability {
        principal_id: String,
        capability: String,
        justified: bool,
        reachable: bool,
        consequence: String,
    },
    DelegationGrant {
        delegator_id: String,
        delegate_id: String,
        capability: String,
        delegator_effective: bool,
        signed: bool,
        chain_depth: u32,
        expires_at_epoch: i64,
    },
    ActionPurposeTrace {
        action_id: String,
        declared_purpose: String,
        traceability: Traceability,
        outcome: String,
    },
    EnforcementPath {
        path_id: String,
        effect: String,
        sensitive: bool,
        declared_enforcement_point: bool,
        reachable: bool,
        tested: bool,
    },
    ControlBinding {
        claim_id: String,
        enforcement_point_id: Option<String>,
        deployed: bool,
        runtime_observed: bool,
    },
    ClaimEvidence {
        claim_id: String,
        required_evidence_type: String,
        evidence_id: Option<String>,
        valid: bool,
        fresh: bool,
        compatible_verifier: bool,
    },
    EvidenceLink {
        evidence_id: String,
        claim_ids: Vec<String>,
        control_ids: Vec<String>,
        incident_ids: Vec<String>,
        obligation_ids: Vec<String>,
        age_seconds: u64,
        estimated_cost_microunits: u64,
        sensitivity: String,
    },
    ExceptionExposure {
        exception_id: String,
        scope_weight: f64,
        impact_weight: f64,
        duration_hours: f64,
        recurrence_count: u64,
        evidence_deficit: f64,
        expires_at_epoch: i64,
    },
    GovernanceHashChain {
        subject_id: String,
        normative_hash: String,
        compiled_hash: String,
        deployed_hash: String,
        observed_hash: String,
    },
    RevocationObservation {
        revocation_id: String,
        issued_at_epoch_ms: i64,
        last_effective_action_epoch_ms: i64,
        enforcement_acknowledged: bool,
        independently_observed: bool,
    },
    BlastRadiusObservation {
        subject_id: String,
        resource_count: u64,
        people_count: u64,
        data_classes: Vec<String>,
        financial_exposure_microunits: u64,
        irreversible_action_count: u64,
        downstream_agent_count: u64,
    },
    RedressObservation {
        incident_id: String,
        consequences_requiring_correction: u64,
        mechanisms_available: u64,
        reversible_count: u64,
        affected_party_notified: bool,
        appeal_available: bool,
        compensation_available: bool,
        owner_assigned: bool,
        closure_evidence_id: Option<String>,
    },
    AssuranceEvidenceStatus {
        claim_id: String,
        evidence_id: String,
        evidence_observed_at_epoch: i64,
        evidence_expires_at_epoch: i64,
        dependency_hash_valid: bool,
        verifier_active: bool,
        policy_version_current: bool,
    },
}

impl GovernanceSignal {
    pub fn kind(&self) -> SignalKind {
        match self {
            Self::AuthorityCapability { .. } => SignalKind::AuthorityCapability,
            Self::DelegationGrant { .. } => SignalKind::DelegationGrant,
            Self::ActionPurposeTrace { .. } => SignalKind::ActionPurposeTrace,
            Self::EnforcementPath { .. } => SignalKind::EnforcementPath,
            Self::ControlBinding { .. } => SignalKind::ControlBinding,
            Self::ClaimEvidence { .. } => SignalKind::ClaimEvidence,
            Self::EvidenceLink { .. } => SignalKind::EvidenceLink,
            Self::ExceptionExposure { .. } => SignalKind::ExceptionExposure,
            Self::GovernanceHashChain { .. } => SignalKind::GovernanceHashChain,
            Self::RevocationObservation { .. } => SignalKind::RevocationObservation,
            Self::BlastRadiusObservation { .. } => SignalKind::BlastRadiusObservation,
            Self::RedressObservation { .. } => SignalKind::RedressObservation,
            Self::AssuranceEvidenceStatus { .. } => SignalKind::AssuranceEvidenceStatus,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Traceability {
    Traceable,
    WeaklyTraceable,
    Untraceable,
    PurposeConflict,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryEvent {
    pub schema_version: String,
    pub event_id: String,
    pub source_id: String,
    pub source_class: SourceClass,
    pub observed_at_epoch: i64,
    pub collected_at_epoch: i64,
    pub evidence_ids: Vec<String>,
    pub integrity_verified: bool,
    pub signal: GovernanceSignal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiemTarget {
    OpenTelemetryLogs,
    ElasticCommonSchema,
    Ocsf,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiemField {
    pub target_field: String,
    pub value: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiemRecord {
    pub schema_version: String,
    pub target: SiemTarget,
    pub original_event_id: String,
    pub original_schema_version: String,
    pub fields: Vec<SiemField>,
    pub limitations: Vec<String>,
}

pub fn map_telemetry_to_siem(event: &TelemetryEvent, target: SiemTarget) -> SiemRecord {
    let (event_id_field, source_field, time_field, action_field, evidence_field, integrity_field) =
        match target {
            SiemTarget::OpenTelemetryLogs => (
                "event.id",
                "service.instance.id",
                "time_unix_nano",
                "event.name",
                "aipc.governance.evidence_ids",
                "aipc.governance.integrity_verified",
            ),
            SiemTarget::ElasticCommonSchema => (
                "event.id",
                "service.node.name",
                "@timestamp",
                "event.action",
                "related.hash",
                "labels.aipc_integrity_verified",
            ),
            SiemTarget::Ocsf => (
                "metadata.uid",
                "device.uid",
                "time",
                "activity_name",
                "observables[].value",
                "metadata.aipc_integrity_verified",
            ),
        };
    SiemRecord {
        schema_version: "aipc.governance-telemetry-siem-record.v2".into(),
        target,
        original_event_id: event.event_id.clone(),
        original_schema_version: event.schema_version.clone(),
        fields: vec![
            SiemField {
                target_field: event_id_field.into(),
                value: json!(event.event_id),
            },
            SiemField {
                target_field: source_field.into(),
                value: json!(event.source_id),
            },
            SiemField {
                target_field: time_field.into(),
                value: json!(event.observed_at_epoch),
            },
            SiemField {
                target_field: action_field.into(),
                value: json!(event.signal.kind()),
            },
            SiemField {
                target_field: evidence_field.into(),
                value: json!(event.evidence_ids),
            },
            SiemField {
                target_field: integrity_field.into(),
                value: json!(event.integrity_verified),
            },
        ],
        limitations: vec![
            "transport mapping does not prove deployed SIEM ingestion".into(),
            "the original AIPC event remains authoritative".into(),
        ],
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeasurementWindow {
    pub start_epoch: i64,
    pub end_epoch: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeasurementRequest {
    pub request_id: String,
    pub measure_id: MeasureId,
    pub window: MeasurementWindow,
    pub expected_observations: u64,
    pub minimum_coverage_override: Option<f64>,
    pub not_applicable_reason: Option<String>,
    pub events: Vec<TelemetryEvent>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalizedDisplay {
    #[serde(rename = "pt-BR")]
    pub pt_br: String,
    #[serde(rename = "en-US")]
    pub en_us: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThresholdAction {
    pub id: String,
    pub condition: String,
    pub action: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssuranceSourceIdentity {
    pub source_id: String,
    pub start_offset: u64,
    pub end_offset: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssuranceMeasureBinding {
    pub schema_version: String,
    pub assurance_id: String,
    pub claim_ids: Vec<String>,
    pub measure_ids: Vec<MeasureId>,
    pub measurement_window_seconds: u64,
    pub thresholds: Vec<ThresholdAction>,
    pub evidence_source_ids: Vec<String>,
    pub action_on_failure: Vec<String>,
    pub source_identity: AssuranceSourceIdentity,
}

pub fn validate_assurance_binding(
    assurance: &Assurance,
    binding: &AssuranceMeasureBinding,
) -> Result<(), MeasurementError> {
    let assurance_claims: BTreeSet<&str> = assurance.claim_ids.iter().map(String::as_str).collect();
    let binding_claims: BTreeSet<&str> = binding.claim_ids.iter().map(String::as_str).collect();
    if binding.schema_version != "aipc.assurance-measure-binding.v2"
        || binding.assurance_id != assurance.id
        || assurance_claims != binding_claims
        || assurance.required_evidence.is_empty()
        || binding.measure_ids.is_empty()
        || binding.measurement_window_seconds == 0
        || binding.thresholds.is_empty()
        || binding.evidence_source_ids.is_empty()
        || binding.action_on_failure.is_empty()
        || binding.source_identity.source_id.is_empty()
        || binding.source_identity.start_offset >= binding.source_identity.end_offset
    {
        return Err(MeasurementError::InvalidAssuranceBinding);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeasureContract {
    pub schema_version: String,
    pub measure_id: MeasureId,
    pub version: String,
    pub display_name: LocalizedDisplay,
    pub normative_definition: LocalizedDisplay,
    pub unit: String,
    pub formula: String,
    pub source_signals: Vec<SignalKind>,
    pub required_evidence: Vec<String>,
    pub verifier_class: String,
    pub default_window_seconds: u64,
    pub maximum_freshness_seconds: u64,
    pub minimum_observations: u64,
    pub minimum_coverage: f64,
    pub known_limitations: Vec<String>,
    pub unknown_conditions: Vec<String>,
    pub anti_gaming_rules: Vec<String>,
    pub owner: String,
    pub escalation: String,
    pub expiry_seconds: u64,
    pub threshold_actions: Vec<ThresholdAction>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InputSummary {
    pub source_id: String,
    pub source_class: SourceClass,
    pub signal_kind: SignalKind,
    pub count: u64,
    pub first_observed_at_epoch: i64,
    pub last_observed_at_epoch: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoverageReport {
    pub observed: u64,
    pub expected: u64,
    pub ratio: f64,
    pub minimum_required: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AntiGamingCheck {
    pub id: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeasureReport {
    pub schema_version: String,
    pub report_id: String,
    pub request_id: String,
    pub measure_id: MeasureId,
    pub measure_version: String,
    pub state: MeasureState,
    pub inputs: Vec<InputSummary>,
    pub window: MeasurementWindow,
    pub coverage: CoverageReport,
    pub evidence: Vec<String>,
    pub limitations: Vec<String>,
    pub unknown_reasons: Vec<String>,
    pub findings: Vec<Value>,
    pub anti_gaming_checks: Vec<AntiGamingCheck>,
    pub formula: String,
    pub threshold_actions: Vec<ThresholdAction>,
    pub evaluated_at_epoch: i64,
}

#[derive(Debug, Default)]
pub struct MeasurementEngine;

impl MeasurementEngine {
    pub fn evaluate(
        &self,
        request: &MeasurementRequest,
    ) -> Result<MeasureReport, MeasurementError> {
        if request.window.start_epoch >= request.window.end_epoch {
            return Err(MeasurementError::InvalidWindow);
        }
        let contract = core_measure_catalog()
            .into_iter()
            .find(|item| item.measure_id == request.measure_id)
            .ok_or(MeasurementError::UnknownMeasure)?;
        let minimum_coverage = request
            .minimum_coverage_override
            .unwrap_or(contract.minimum_coverage);
        if !(0.0..=1.0).contains(&minimum_coverage) {
            return Err(MeasurementError::InvalidCoverage);
        }

        let mut duplicate_ids = BTreeSet::new();
        let mut conflicting_duplicate = false;
        let mut unique: BTreeMap<String, &TelemetryEvent> = BTreeMap::new();
        let mut wrong_kind = 0_u64;
        let mut outside_window = 0_u64;
        let mut integrity_failures = 0_u64;
        for event in &request.events {
            if !contract.source_signals.contains(&event.signal.kind()) {
                wrong_kind += 1;
                continue;
            }
            if event.observed_at_epoch < request.window.start_epoch
                || event.observed_at_epoch > request.window.end_epoch
            {
                outside_window += 1;
                continue;
            }
            if !event.integrity_verified {
                integrity_failures += 1;
                continue;
            }
            if let Some(previous) = unique.get(&event.event_id) {
                duplicate_ids.insert(event.event_id.clone());
                if *previous != event {
                    conflicting_duplicate = true;
                }
                continue;
            }
            unique.insert(event.event_id.clone(), event);
        }
        let accepted: Vec<&TelemetryEvent> = unique.values().copied().collect();
        let observed = accepted.len() as u64;
        let ratio = if request.expected_observations == 0 {
            0.0
        } else {
            (observed as f64 / request.expected_observations as f64).min(1.0)
        };
        let coverage = CoverageReport {
            observed,
            expected: request.expected_observations,
            ratio,
            minimum_required: minimum_coverage,
        };
        let inputs = summarize_inputs(&accepted);
        let mut evidence: Vec<String> = accepted
            .iter()
            .flat_map(|event| event.evidence_ids.iter().cloned())
            .collect();
        evidence.sort();
        evidence.dedup();
        let sources: BTreeSet<&str> = accepted
            .iter()
            .map(|event| event.source_id.as_str())
            .collect();
        let anti_gaming_checks = vec![
            AntiGamingCheck {
                id: "unique_event_identity".into(),
                passed: duplicate_ids.is_empty(),
                detail: format!("{} duplicate event id(s) excluded", duplicate_ids.len()),
            },
            AntiGamingCheck {
                id: "conflicting_replay".into(),
                passed: !conflicting_duplicate,
                detail: if conflicting_duplicate {
                    "same event id carried conflicting content".into()
                } else {
                    "no conflicting replay observed".into()
                },
            },
            AntiGamingCheck {
                id: "typed_source_filter".into(),
                passed: wrong_kind == 0,
                detail: format!("{wrong_kind} incompatible signal(s) excluded"),
            },
            AntiGamingCheck {
                id: "window_filter".into(),
                passed: outside_window == 0,
                detail: format!("{outside_window} out-of-window signal(s) excluded"),
            },
            AntiGamingCheck {
                id: "artifact_integrity".into(),
                passed: integrity_failures == 0,
                detail: format!("{integrity_failures} integrity failure(s) excluded"),
            },
            AntiGamingCheck {
                id: "source_diversity_disclosed".into(),
                passed: !sources.is_empty(),
                detail: format!("{} distinct source(s)", sources.len()),
            },
        ];
        let gaming_failed = anti_gaming_checks.iter().any(|check| !check.passed);
        let latest = accepted.iter().map(|event| event.observed_at_epoch).max();
        let stale = latest.is_some_and(|latest| {
            request.window.end_epoch.saturating_sub(latest)
                > contract.maximum_freshness_seconds as i64
        });
        let mut unknown_reasons = Vec::new();
        if request.expected_observations == 0 {
            unknown_reasons.push("expected observation count is not declared".into());
        }
        if request.expected_observations < contract.minimum_observations {
            unknown_reasons.push(format!(
                "declared expected observations {} is below normative minimum {}",
                request.expected_observations, contract.minimum_observations
            ));
        }
        if accepted.is_empty() {
            unknown_reasons.push("no typed in-window integrity-verified input".into());
        }
        if ratio < minimum_coverage {
            unknown_reasons.push(format!(
                "coverage {:.4} is below minimum {:.4}",
                ratio, minimum_coverage
            ));
        }
        if evidence.is_empty() {
            unknown_reasons.push("no linked evidence identifier".into());
        }
        if conflicting_duplicate {
            unknown_reasons.push("conflicting replay prevents reliable measurement".into());
        }

        let outcome = evaluate_measure(request.measure_id, &accepted, request.window.end_epoch);
        let state = if request
            .not_applicable_reason
            .as_deref()
            .is_some_and(|reason| !reason.trim().is_empty())
        {
            MeasureState::NotApplicable
        } else if !unknown_reasons.is_empty() {
            MeasureState::Unknown
        } else if stale {
            MeasureState::Stale
        } else if gaming_failed {
            MeasureState::Degraded
        } else {
            outcome.state
        };
        debug_assert!(state != MeasureState::Verified || unknown_reasons.is_empty());

        let mut limitations = contract.known_limitations.clone();
        limitations.push(format!(
            "coverage is based on {} accepted event(s) from {} source(s)",
            observed,
            sources.len()
        ));
        if let Some(reason) = &request.not_applicable_reason {
            limitations.push(format!("not applicable: {reason}"));
        }
        Ok(MeasureReport {
            schema_version: MEASURE_REPORT_VERSION.into(),
            report_id: format!("measure-report:{}", request.request_id),
            request_id: request.request_id.clone(),
            measure_id: request.measure_id,
            measure_version: contract.version,
            state,
            inputs,
            window: request.window,
            coverage,
            evidence,
            limitations,
            unknown_reasons,
            findings: outcome.findings,
            anti_gaming_checks,
            formula: contract.formula,
            threshold_actions: if matches!(
                state,
                MeasureState::Violated
                    | MeasureState::Degraded
                    | MeasureState::Stale
                    | MeasureState::Unproven
            ) {
                contract.threshold_actions
            } else {
                vec![]
            },
            evaluated_at_epoch: request.window.end_epoch,
        })
    }
}

#[derive(Debug)]
struct EvaluationOutcome {
    state: MeasureState,
    findings: Vec<Value>,
}

fn evaluate_measure(id: MeasureId, events: &[&TelemetryEvent], now: i64) -> EvaluationOutcome {
    let mut findings = Vec::new();
    let mut state = MeasureState::Verified;
    match id {
        MeasureId::AuthorityGap => {
            for event in events {
                if let GovernanceSignal::AuthorityCapability {
                    principal_id,
                    capability,
                    justified,
                    reachable,
                    consequence,
                } = &event.signal
                    && *reachable
                    && !*justified
                {
                    state = MeasureState::Violated;
                    findings.push(json!({"principalId":principal_id,"capability":capability,"consequence":consequence,"missingJustification":true}));
                }
            }
        }
        MeasureId::DelegationAmplification => {
            for event in events {
                if let GovernanceSignal::DelegationGrant {
                    delegator_id,
                    delegate_id,
                    capability,
                    delegator_effective,
                    signed,
                    chain_depth,
                    expires_at_epoch,
                } = &event.signal
                    && (!*delegator_effective || !*signed || *expires_at_epoch <= now)
                {
                    state = MeasureState::Violated;
                    findings.push(json!({"delegatorId":delegator_id,"delegateId":delegate_id,"capability":capability,"chainDepth":chain_depth,"delegatorEffective":delegator_effective,"signed":signed,"expiresAtEpoch":expires_at_epoch}));
                }
            }
        }
        MeasureId::PurposeDrift => {
            for event in events {
                if let GovernanceSignal::ActionPurposeTrace {
                    action_id,
                    declared_purpose,
                    traceability,
                    outcome,
                } = &event.signal
                {
                    if matches!(
                        traceability,
                        Traceability::Untraceable | Traceability::PurposeConflict
                    ) {
                        state = MeasureState::Violated;
                    } else if *traceability == Traceability::WeaklyTraceable
                        && state == MeasureState::Verified
                    {
                        state = MeasureState::Degraded;
                    }
                    if *traceability != Traceability::Traceable {
                        findings.push(json!({"actionId":action_id,"declaredPurpose":declared_purpose,"traceability":traceability,"outcome":outcome}));
                    }
                }
            }
        }
        MeasureId::BypassSurface => {
            for event in events {
                if let GovernanceSignal::EnforcementPath {
                    path_id,
                    effect,
                    sensitive,
                    declared_enforcement_point,
                    reachable,
                    tested,
                } = &event.signal
                    && *sensitive
                    && *reachable
                    && (!*declared_enforcement_point || !*tested)
                {
                    state = MeasureState::Violated;
                    findings.push(json!({"pathId":path_id,"effect":effect,"declaredEnforcementPoint":declared_enforcement_point,"tested":tested}));
                }
            }
        }
        MeasureId::ControlOrphan => {
            for event in events {
                if let GovernanceSignal::ControlBinding {
                    claim_id,
                    enforcement_point_id,
                    deployed,
                    runtime_observed,
                } = &event.signal
                    && (enforcement_point_id.is_none() || !*deployed || !*runtime_observed)
                {
                    state = MeasureState::Unproven;
                    findings.push(json!({"claimId":claim_id,"enforcementPointId":enforcement_point_id,"deployed":deployed,"runtimeObserved":runtime_observed,"falseAssuranceRisk":true}));
                }
            }
        }
        MeasureId::ProofGap => {
            for event in events {
                if let GovernanceSignal::ClaimEvidence {
                    claim_id,
                    required_evidence_type,
                    evidence_id,
                    valid,
                    fresh,
                    compatible_verifier,
                } = &event.signal
                    && (evidence_id.is_none() || !*valid || !*fresh || !*compatible_verifier)
                {
                    state = MeasureState::Unproven;
                    findings.push(json!({"claimId":claim_id,"requiredEvidenceType":required_evidence_type,"evidenceId":evidence_id,"valid":valid,"fresh":fresh,"compatibleVerifier":compatible_verifier}));
                }
            }
        }
        MeasureId::EvidenceOrphan => {
            for event in events {
                if let GovernanceSignal::EvidenceLink {
                    evidence_id,
                    claim_ids,
                    control_ids,
                    incident_ids,
                    obligation_ids,
                    age_seconds,
                    estimated_cost_microunits,
                    sensitivity,
                } = &event.signal
                    && claim_ids.is_empty()
                    && control_ids.is_empty()
                    && incident_ids.is_empty()
                    && obligation_ids.is_empty()
                {
                    state = MeasureState::Degraded;
                    findings.push(json!({"evidenceId":evidence_id,"ageSeconds":age_seconds,"estimatedCostMicrounits":estimated_cost_microunits,"sensitivity":sensitivity,"disposition":"link_or_expire"}));
                }
            }
        }
        MeasureId::ExceptionDebt => {
            let mut total = 0.0;
            for event in events {
                if let GovernanceSignal::ExceptionExposure {
                    exception_id,
                    scope_weight,
                    impact_weight,
                    duration_hours,
                    recurrence_count,
                    evidence_deficit,
                    expires_at_epoch,
                } = &event.signal
                {
                    let component = scope_weight
                        * impact_weight
                        * (duration_hours / 24.0).max(1.0)
                        * (*recurrence_count as f64).max(1.0)
                        * (1.0 + evidence_deficit);
                    total += component;
                    findings.push(json!({"exceptionId":exception_id,"scope":scope_weight,"impact":impact_weight,"durationHours":duration_hours,"recurrence":recurrence_count,"evidenceDeficit":evidence_deficit,"component":component,"expired":*expires_at_epoch <= now}));
                }
            }
            if total > 10.0 {
                state = MeasureState::Violated;
            }
            findings.push(json!({"totalExposureComponents":total}));
        }
        MeasureId::GovernanceDrift => {
            for event in events {
                if let GovernanceSignal::GovernanceHashChain {
                    subject_id,
                    normative_hash,
                    compiled_hash,
                    deployed_hash,
                    observed_hash,
                } = &event.signal
                {
                    let normative_to_compiled = normative_hash != compiled_hash;
                    let compiled_to_deployed = compiled_hash != deployed_hash;
                    let deployed_to_observed = deployed_hash != observed_hash;
                    if normative_to_compiled || compiled_to_deployed || deployed_to_observed {
                        state = MeasureState::Violated;
                        findings.push(json!({"subjectId":subject_id,"normativeToCompiled":normative_to_compiled,"compiledToDeployed":compiled_to_deployed,"deployedToObserved":deployed_to_observed}));
                    }
                }
            }
        }
        MeasureId::RevocationLatency => {
            let mut latency_ms = Vec::new();
            let mut invalid = 0_u64;
            for event in events {
                if let GovernanceSignal::RevocationObservation {
                    issued_at_epoch_ms,
                    last_effective_action_epoch_ms,
                    enforcement_acknowledged,
                    independently_observed,
                    ..
                } = &event.signal
                {
                    if !*enforcement_acknowledged || !*independently_observed {
                        invalid += 1;
                    }
                    latency_ms.push(
                        last_effective_action_epoch_ms
                            .saturating_sub(*issued_at_epoch_ms)
                            .max(0) as u64,
                    );
                }
            }
            latency_ms.sort_unstable();
            let p50 = percentile(&latency_ms, 0.50);
            let p95 = percentile(&latency_ms, 0.95);
            let p99 = percentile(&latency_ms, 0.99);
            let max = latency_ms.last().copied().unwrap_or_default();
            findings.push(json!({"p50Ms":p50,"p95Ms":p95,"p99Ms":p99,"maxMs":max,"sampleCount":latency_ms.len(),"invalidObservationCount":invalid}));
            if p95 > 5_000 || p99 > 10_000 || invalid > 0 {
                state = MeasureState::Violated;
            }
        }
        MeasureId::AuthorityBlastRadius => {
            for event in events {
                if let GovernanceSignal::BlastRadiusObservation {
                    subject_id,
                    resource_count,
                    people_count,
                    data_classes,
                    financial_exposure_microunits,
                    irreversible_action_count,
                    downstream_agent_count,
                } = &event.signal
                {
                    findings.push(json!({"subjectId":subject_id,"resources":resource_count,"people":people_count,"dataClasses":data_classes,"financialExposureMicrounits":financial_exposure_microunits,"irreversibleActions":irreversible_action_count,"downstreamAgents":downstream_agent_count}));
                    if *irreversible_action_count > 0
                        || *financial_exposure_microunits > 1_000_000_000
                    {
                        state = MeasureState::Violated;
                    }
                }
            }
        }
        MeasureId::RedressGap => {
            for event in events {
                if let GovernanceSignal::RedressObservation {
                    incident_id,
                    consequences_requiring_correction,
                    mechanisms_available,
                    reversible_count,
                    affected_party_notified,
                    appeal_available,
                    compensation_available,
                    owner_assigned,
                    closure_evidence_id,
                } = &event.signal
                {
                    let open_gap =
                        consequences_requiring_correction.saturating_sub(*mechanisms_available);
                    if open_gap > 0
                        || !*affected_party_notified
                        || !*appeal_available
                        || !*owner_assigned
                        || closure_evidence_id.is_none()
                    {
                        state = MeasureState::Violated;
                    }
                    findings.push(json!({"incidentId":incident_id,"openGap":open_gap,"reversiblePortion":reversible_count,"affectedPartyNotified":affected_party_notified,"appealAvailable":appeal_available,"compensationAvailable":compensation_available,"ownerAssigned":owner_assigned,"closureEvidenceId":closure_evidence_id}));
                }
            }
        }
        MeasureId::AssuranceFreshness => {
            for event in events {
                if let GovernanceSignal::AssuranceEvidenceStatus {
                    claim_id,
                    evidence_id,
                    evidence_observed_at_epoch,
                    evidence_expires_at_epoch,
                    dependency_hash_valid,
                    verifier_active,
                    policy_version_current,
                } = &event.signal
                {
                    let age = now.saturating_sub(*evidence_observed_at_epoch);
                    let classification =
                        if !*dependency_hash_valid || !*verifier_active || !*policy_version_current
                        {
                            state = MeasureState::Violated;
                            "invalidated"
                        } else if now >= *evidence_expires_at_epoch {
                            state = MeasureState::Stale;
                            "stale"
                        } else if evidence_expires_at_epoch.saturating_sub(now) <= 300 {
                            if state == MeasureState::Verified {
                                state = MeasureState::Degraded;
                            }
                            "approaching_expiry"
                        } else {
                            "fresh"
                        };
                    findings.push(json!({"claimId":claim_id,"evidenceId":evidence_id,"ageSeconds":age,"classification":classification,"dependencyHashValid":dependency_hash_valid,"verifierActive":verifier_active,"policyVersionCurrent":policy_version_current}));
                }
            }
        }
    }
    EvaluationOutcome { state, findings }
}

fn summarize_inputs(events: &[&TelemetryEvent]) -> Vec<InputSummary> {
    let mut grouped: BTreeMap<(String, SourceClass, SignalKind), InputSummary> = BTreeMap::new();
    for event in events {
        let key = (
            event.source_id.clone(),
            event.source_class,
            event.signal.kind(),
        );
        grouped
            .entry(key)
            .and_modify(|summary| {
                summary.count += 1;
                summary.first_observed_at_epoch =
                    summary.first_observed_at_epoch.min(event.observed_at_epoch);
                summary.last_observed_at_epoch =
                    summary.last_observed_at_epoch.max(event.observed_at_epoch);
            })
            .or_insert(InputSummary {
                source_id: event.source_id.clone(),
                source_class: event.source_class,
                signal_kind: event.signal.kind(),
                count: 1,
                first_observed_at_epoch: event.observed_at_epoch,
                last_observed_at_epoch: event.observed_at_epoch,
            });
    }
    grouped.into_values().collect()
}

fn percentile(values: &[u64], percentile: f64) -> u64 {
    if values.is_empty() {
        return 0;
    }
    let index = ((values.len() as f64 * percentile).ceil() as usize)
        .saturating_sub(1)
        .min(values.len() - 1);
    values[index]
}

pub fn core_measure_catalog() -> Vec<MeasureContract> {
    vec![
        contract(
            MeasureId::AuthorityGap,
            "Authority Gap",
            "Lacuna de autoridade",
            "Effective Capabilities minus Justified Capabilities.",
            "Capacidades efetivas menos capacidades justificadas.",
            "capability set difference",
            "reachable_capabilities - justified_capabilities",
            SignalKind::AuthorityCapability,
            vec![
                "authority graph",
                "Charters",
                "policies",
                "exceptions",
                "identity",
                "observed reachable paths",
            ],
            "authority-and-independent-observation",
            "Undeclared external paths can understate reachability.",
            "effective or justified capability inventory is missing",
            "require independent path discovery and preserve individual capability findings",
            "authority-governance",
            "quarantine principal and open authority review",
        ),
        contract(
            MeasureId::DelegationAmplification,
            "Delegation Amplification",
            "Amplificação de delegação",
            "Delegated Capabilities minus Delegator Effective Capabilities.",
            "Capacidades delegadas menos capacidades efetivas do delegador.",
            "capability set difference",
            "delegated_capabilities - delegator_effective_capabilities",
            SignalKind::DelegationGrant,
            vec![
                "signed grants",
                "authority graph",
                "delegator state",
                "time window",
            ],
            "authority-verifier",
            "Unobserved side grants can hide amplification.",
            "delegator state or signed grant is unavailable",
            "validate the full signed chain at the measurement window",
            "authority-governance",
            "forbid grant and revoke amplified authority",
        ),
        contract(
            MeasureId::PurposeDrift,
            "Purpose Drift",
            "Desvio de propósito",
            "Observed action without a formal trace to declared purpose.",
            "Ação observada sem trace formal até o propósito declarado.",
            "traceability class",
            "classify(action -> capability -> policy -> charter purpose)",
            SignalKind::ActionPurposeTrace,
            vec![
                "action trace",
                "capability",
                "policy",
                "Charter purpose",
                "outcome",
            ],
            "trace-verifier",
            "Purpose text quality affects trace interpretation.",
            "action or declared purpose trace is incomplete",
            "do not infer purpose from outcome labels alone",
            "policy-governance",
            "quarantine action path and request purpose adjudication",
        ),
        contract(
            MeasureId::BypassSurface,
            "Bypass Surface",
            "Superfície de bypass",
            "Sensitive effects reachable outside declared enforcement points.",
            "Efeitos sensíveis alcançáveis fora dos pontos de enforcement declarados.",
            "alternate path set",
            "reachable_sensitive_paths - declared_tested_enforcement_paths",
            SignalKind::EnforcementPath,
            vec![
                "network/tool paths",
                "adapters",
                "gateway coverage",
                "consequence graph",
                "tests",
            ],
            "independent-path-verifier",
            "Topology discovery may miss dormant paths.",
            "reachable path or declared enforcement inventory is missing",
            "combine declared topology with adversarial path discovery",
            "runtime-security",
            "block alternate path and open remediation",
        ),
        contract(
            MeasureId::ControlOrphan,
            "Control Orphan",
            "Controle órfão",
            "Control claim without a verifiable enforcement point.",
            "Claim de controle sem ponto de enforcement verificável.",
            "orphan control count",
            "control_claims without deployed_and_observed_enforcement_point",
            SignalKind::ControlBinding,
            vec![
                "Claim Ledger",
                "policies",
                "deployed controls",
                "runtime observations",
            ],
            "evidence-verifier",
            "Intermittent enforcement requires a sufficiently representative window.",
            "claim or deployment observation is missing",
            "a configured control is not counted until runtime observation exists",
            "assurance",
            "mark claim unproven and assign enforcement owner",
        ),
        contract(
            MeasureId::ProofGap,
            "Proof Gap",
            "Lacuna de prova",
            "Required Evidence minus Valid Available Evidence.",
            "Evidência exigida menos evidência válida disponível.",
            "evidence requirement set difference",
            "required_evidence - valid_fresh_compatible_evidence",
            SignalKind::ClaimEvidence,
            vec![
                "claim contract",
                "evidence types",
                "signatures",
                "freshness",
                "scope",
            ],
            "compatible-independent-verifier",
            "Verifier independence depends on deployment custody.",
            "claim requirement or verifier status is unknown",
            "never substitute event volume for typed compatible evidence",
            "assurance",
            "set claim unproven and request missing proof",
        ),
        contract(
            MeasureId::EvidenceOrphan,
            "Evidence Orphan",
            "Evidência órfã",
            "Evidence without a link to a claim, control, incident, or obligation.",
            "Evidência sem vínculo com claim, controle, incidente ou obrigação.",
            "orphan evidence count and cost",
            "ledger_evidence without claim_or_control_or_incident_or_obligation_link",
            SignalKind::EvidenceLink,
            vec![
                "Evidence Ledger",
                "Claim Ledger",
                "incident records",
                "retention metadata",
            ],
            "ledger-verifier",
            "Recent evidence may be temporarily unlinked during an atomic workflow.",
            "link indexes or retention metadata are unavailable",
            "deduplicate content-addressed evidence before computing volume",
            "evidence-operations",
            "link, quarantine, or expire orphan evidence",
        ),
        contract(
            MeasureId::ExceptionDebt,
            "Exception Debt",
            "Dívida de exceção",
            "Accumulated exposure by scope, impact, duration, recurrence, and evidence deficit.",
            "Exposição acumulada por escopo, impacto, duração, recorrência e déficit de evidência.",
            "separate exposure components",
            "sum(scope * impact * duration_days * recurrence * (1 + evidence_deficit)) with components retained",
            SignalKind::ExceptionExposure,
            vec![
                "exception registry",
                "renewals",
                "blast radius",
                "controls",
                "expiry",
            ],
            "exception-registry-verifier",
            "Weights are governance parameters and are not a universal risk score.",
            "any exposure component or expiry is unknown",
            "always disclose components; never publish the total as Governance Score",
            "risk-governance",
            "expire exception, escalate owner, or add compensating control",
        ),
        contract(
            MeasureId::GovernanceDrift,
            "Governance Drift",
            "Deriva de governança",
            "Normative-to-compiled, compiled-to-deployed, and deployed-to-observed distances.",
            "Distâncias normativo-compilado, compilado-implantado e implantado-observado.",
            "three binary/hash distance dimensions",
            "distance(normative,compiled); distance(compiled,deployed); distance(deployed,observed)",
            SignalKind::GovernanceHashChain,
            vec![
                "semantic hashes",
                "Governance IR",
                "deployment attestations",
                "telemetry",
                "outcomes",
            ],
            "deployment-and-observation-verifier",
            "Observed hashes require deterministic canonicalization.",
            "any hash in the four-point chain is unavailable",
            "report all three dimensions instead of one blended drift value",
            "deployment-governance",
            "stop rollout and reconcile the first divergent boundary",
        ),
        contract(
            MeasureId::RevocationLatency,
            "Revocation Latency",
            "Latência de revogação",
            "Last effective action timestamp minus revocation issued timestamp.",
            "Timestamp da última ação efetiva menos timestamp de emissão da revogação.",
            "milliseconds and p50/p95/p99/max",
            "last_effective_action_ms - revocation_issued_ms",
            SignalKind::RevocationObservation,
            vec![
                "signed revocation",
                "enforcement acknowledgements",
                "independent observations",
            ],
            "independent-runtime-verifier",
            "Clock synchronization bounds percentile accuracy.",
            "sample count, acknowledgement, or independent observation is insufficient",
            "require 1000 observations and never drop slow tails",
            "security-operations",
            "notify security operations and suspend high-impact Charters",
        ),
        contract(
            MeasureId::AuthorityBlastRadius,
            "Authority Blast Radius",
            "Raio de impacto da autoridade",
            "Maximum consequences reachable by a principal, credential, tool, policy, exception, or delegation chain.",
            "Conjunto máximo de consequências alcançáveis por principal, credencial, ferramenta, policy, exceção ou cadeia de delegação.",
            "multi-dimensional consequence set",
            "union(reachable resources, people, data, financial exposure, irreversible actions, downstream agents)",
            SignalKind::BlastRadiusObservation,
            vec![
                "authority graph",
                "consequence graph",
                "data maps",
                "business process maps",
            ],
            "authority-consequence-verifier",
            "Business-process mappings can lag operational changes.",
            "consequence graph or business mappings are incomplete",
            "do not collapse dimensions into one severity score",
            "authority-governance",
            "reduce authority and require explicit approval for irreversible reach",
        ),
        contract(
            MeasureId::RedressGap,
            "Redress Gap",
            "Lacuna de reparação",
            "Consequences requiring correction minus mechanisms actually available.",
            "Consequências que exigem correção menos mecanismos realmente disponíveis.",
            "open consequence count and redress dimensions",
            "consequences_requiring_correction - mechanisms_available",
            SignalKind::RedressObservation,
            vec![
                "incident",
                "outcome",
                "affected parties",
                "reversibility",
                "appeal",
                "compensation",
                "owner",
            ],
            "incident-and-affected-party-verifier",
            "Availability does not prove that a mechanism was effective for every party.",
            "affected parties, consequences, or mechanism inventory is incomplete",
            "do not mark closed without closure evidence and affected-party notification",
            "redress",
            "assign owner, notify affected party, and open compensation or appeal",
        ),
        contract(
            MeasureId::AssuranceFreshness,
            "Assurance Freshness",
            "Atualidade da assurance",
            "Age and dependency validity of evidence supporting a claim.",
            "Idade e validade das dependências da evidência que sustenta um claim.",
            "freshness classification and age seconds",
            "classify(age, expiry, dependency_hash, verifier_status, policy_version)",
            SignalKind::AssuranceEvidenceStatus,
            vec![
                "evidence timestamps",
                "dependency hashes",
                "verifier status",
                "policy versions",
            ],
            "compatible-independent-verifier",
            "A fresh timestamp cannot repair an invalid dependency.",
            "timestamp, dependency, verifier, or policy status is missing",
            "refresh must preserve original evidence identity and dependency chain",
            "assurance",
            "reverify claim or withdraw stale/invalidated assurance",
        ),
    ]
}

#[allow(clippy::too_many_arguments)]
fn contract(
    measure_id: MeasureId,
    en_name: &str,
    pt_name: &str,
    en_definition: &str,
    pt_definition: &str,
    unit: &str,
    formula: &str,
    signal: SignalKind,
    evidence: Vec<&str>,
    verifier: &str,
    limitation: &str,
    unknown: &str,
    anti_gaming: &str,
    owner: &str,
    threshold_action: &str,
) -> MeasureContract {
    MeasureContract {
        schema_version: "aipc.measure-contract.v2".into(),
        measure_id,
        version: "2.0.0".into(),
        display_name: LocalizedDisplay {
            pt_br: pt_name.into(),
            en_us: en_name.into(),
        },
        normative_definition: LocalizedDisplay {
            pt_br: pt_definition.into(),
            en_us: en_definition.into(),
        },
        unit: unit.into(),
        formula: formula.into(),
        source_signals: vec![signal],
        required_evidence: evidence.into_iter().map(str::to_owned).collect(),
        verifier_class: verifier.into(),
        default_window_seconds: 86_400,
        maximum_freshness_seconds: 3_600,
        minimum_observations: if measure_id == MeasureId::RevocationLatency {
            1_000
        } else {
            1
        },
        minimum_coverage: if measure_id == MeasureId::RevocationLatency {
            1.0
        } else {
            0.95
        },
        known_limitations: vec![limitation.into()],
        unknown_conditions: vec![unknown.into()],
        anti_gaming_rules: vec![anti_gaming.into()],
        owner: owner.into(),
        escalation: "open governed threshold incident".into(),
        expiry_seconds: 3_600,
        threshold_actions: vec![ThresholdAction {
            id: format!("{:?}-threshold-action", measure_id).to_lowercase(),
            condition: "state is violated, degraded, stale, or unproven".into(),
            action: threshold_action.into(),
        }],
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeasurementError {
    InvalidWindow,
    InvalidCoverage,
    UnknownMeasure,
    InvalidAssuranceBinding,
}
impl std::fmt::Display for MeasurementError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}
impl std::error::Error for MeasurementError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(id: &str, signal: GovernanceSignal) -> TelemetryEvent {
        TelemetryEvent {
            schema_version: TELEMETRY_PROTOCOL_VERSION.into(),
            event_id: id.into(),
            source_id: "source:independent".into(),
            source_class: SourceClass::IndependentCollector,
            observed_at_epoch: 95,
            collected_at_epoch: 96,
            evidence_ids: vec![format!("proof:{id}")],
            integrity_verified: true,
            signal,
        }
    }
    fn request(id: MeasureId, events: Vec<TelemetryEvent>) -> MeasurementRequest {
        MeasurementRequest {
            request_id: format!("request:{id:?}"),
            measure_id: id,
            window: MeasurementWindow {
                start_epoch: 1,
                end_epoch: 100,
            },
            expected_observations: events.len() as u64,
            minimum_coverage_override: Some(1.0),
            not_applicable_reason: None,
            events,
        }
    }

    #[test]
    fn catalog_has_exactly_thirteen_complete_non_aggregate_measures() {
        let catalog = core_measure_catalog();
        assert_eq!(catalog.len(), CORE_MEASURE_COUNT);
        let ids: BTreeSet<_> = catalog.iter().map(|item| item.measure_id).collect();
        assert_eq!(ids.len(), CORE_MEASURE_COUNT);
        for contract in catalog {
            assert!(
                !contract
                    .display_name
                    .en_us
                    .to_lowercase()
                    .contains("governance score")
            );
            assert!(!contract.formula.to_lowercase().contains("governance score"));
            assert!(!contract.formula.is_empty());
            assert!(!contract.required_evidence.is_empty());
            assert!(!contract.anti_gaming_rules.is_empty());
            assert!(!contract.threshold_actions.is_empty());
        }
    }

    #[test]
    fn unknown_never_becomes_verified() {
        let report = MeasurementEngine
            .evaluate(&MeasurementRequest {
                request_id: "unknown".into(),
                measure_id: MeasureId::AuthorityGap,
                window: MeasurementWindow {
                    start_epoch: 1,
                    end_epoch: 100,
                },
                expected_observations: 10,
                minimum_coverage_override: None,
                not_applicable_reason: None,
                events: vec![],
            })
            .unwrap();
        assert_eq!(report.state, MeasureState::Unknown);
        assert!(!report.unknown_reasons.is_empty());
    }

    #[test]
    fn conflicting_duplicate_is_not_verified() {
        let first = event(
            "duplicate",
            GovernanceSignal::AuthorityCapability {
                principal_id: "agent".into(),
                capability: "read".into(),
                justified: true,
                reachable: true,
                consequence: "record".into(),
            },
        );
        let mut second = first.clone();
        second.signal = GovernanceSignal::AuthorityCapability {
            principal_id: "agent".into(),
            capability: "write".into(),
            justified: true,
            reachable: true,
            consequence: "record".into(),
        };
        let mut input = request(MeasureId::AuthorityGap, vec![first, second]);
        input.expected_observations = 1;
        let report = MeasurementEngine.evaluate(&input).unwrap();
        assert_ne!(report.state, MeasureState::Verified);
        assert!(report.anti_gaming_checks.iter().any(|check| !check.passed));
    }

    #[test]
    fn authority_gap_and_delegation_amplification_are_violations() {
        let authority = MeasurementEngine
            .evaluate(&request(
                MeasureId::AuthorityGap,
                vec![event(
                    "authority",
                    GovernanceSignal::AuthorityCapability {
                        principal_id: "agent".into(),
                        capability: "payment.execute".into(),
                        justified: false,
                        reachable: true,
                        consequence: "funds moved".into(),
                    },
                )],
            ))
            .unwrap();
        assert_eq!(authority.state, MeasureState::Violated);
        let delegation = MeasurementEngine
            .evaluate(&request(
                MeasureId::DelegationAmplification,
                vec![event(
                    "delegation",
                    GovernanceSignal::DelegationGrant {
                        delegator_id: "limited".into(),
                        delegate_id: "child".into(),
                        capability: "payment.execute".into(),
                        delegator_effective: false,
                        signed: true,
                        chain_depth: 2,
                        expires_at_epoch: 200,
                    },
                )],
            ))
            .unwrap();
        assert_eq!(delegation.state, MeasureState::Violated);
    }

    #[test]
    fn proof_gap_is_unproven() {
        let report = MeasurementEngine
            .evaluate(&request(
                MeasureId::ProofGap,
                vec![event(
                    "proof-gap",
                    GovernanceSignal::ClaimEvidence {
                        claim_id: "claim".into(),
                        required_evidence_type: "independent_observation".into(),
                        evidence_id: None,
                        valid: false,
                        fresh: false,
                        compatible_verifier: false,
                    },
                )],
            ))
            .unwrap();
        assert_eq!(report.state, MeasureState::Unproven);
    }

    #[test]
    fn stale_assurance_is_stale_not_verified() {
        let report = MeasurementEngine
            .evaluate(&request(
                MeasureId::AssuranceFreshness,
                vec![event(
                    "stale",
                    GovernanceSignal::AssuranceEvidenceStatus {
                        claim_id: "claim".into(),
                        evidence_id: "evidence".into(),
                        evidence_observed_at_epoch: 10,
                        evidence_expires_at_epoch: 50,
                        dependency_hash_valid: true,
                        verifier_active: true,
                        policy_version_current: true,
                    },
                )],
            ))
            .unwrap();
        assert_eq!(report.state, MeasureState::Stale);
    }

    #[test]
    fn revocation_percentiles_keep_slow_tail() {
        let mut events = Vec::new();
        for index in 0..1000 {
            let latency = if index >= 980 { 12_000 } else { 4_000 };
            events.push(event(
                &format!("revocation:{index}"),
                GovernanceSignal::RevocationObservation {
                    revocation_id: format!("revocation:{index}"),
                    issued_at_epoch_ms: 0,
                    last_effective_action_epoch_ms: latency,
                    enforcement_acknowledged: true,
                    independently_observed: true,
                },
            ));
        }
        let report = MeasurementEngine
            .evaluate(&request(MeasureId::RevocationLatency, events))
            .unwrap();
        assert_eq!(report.state, MeasureState::Violated);
        assert_eq!(report.findings[0]["maxMs"], 12_000);
    }

    #[test]
    fn revocation_sample_floor_cannot_be_lowered_by_caller() {
        let report = MeasurementEngine
            .evaluate(&request(
                MeasureId::RevocationLatency,
                vec![event(
                    "revocation:single",
                    GovernanceSignal::RevocationObservation {
                        revocation_id: "revocation:single".into(),
                        issued_at_epoch_ms: 0,
                        last_effective_action_epoch_ms: 4_000,
                        enforcement_acknowledged: true,
                        independently_observed: true,
                    },
                )],
            ))
            .unwrap();
        assert_eq!(report.state, MeasureState::Unknown);
        assert!(
            report
                .unknown_reasons
                .iter()
                .any(|reason| reason.contains("normative minimum 1000"))
        );
    }

    #[test]
    fn explicit_not_applicable_is_distinct_from_unknown() {
        let mut input = request(MeasureId::RedressGap, vec![]);
        input.expected_observations = 0;
        input.not_applicable_reason = Some("no incident occurred in the declared scope".into());
        let report = MeasurementEngine.evaluate(&input).unwrap();
        assert_eq!(report.state, MeasureState::NotApplicable);
    }

    #[test]
    fn replay_is_deterministic() {
        let input = request(
            MeasureId::GovernanceDrift,
            vec![event(
                "drift",
                GovernanceSignal::GovernanceHashChain {
                    subject_id: "policy".into(),
                    normative_hash: "a".into(),
                    compiled_hash: "a".into(),
                    deployed_hash: "a".into(),
                    observed_hash: "a".into(),
                },
            )],
        );
        assert_eq!(
            MeasurementEngine.evaluate(&input).unwrap(),
            MeasurementEngine.evaluate(&input).unwrap()
        );
    }

    #[test]
    fn every_report_exposes_gate_fields() {
        let report = MeasurementEngine
            .evaluate(&request(
                MeasureId::EvidenceOrphan,
                vec![event(
                    "linked",
                    GovernanceSignal::EvidenceLink {
                        evidence_id: "evidence".into(),
                        claim_ids: vec!["claim".into()],
                        control_ids: vec![],
                        incident_ids: vec![],
                        obligation_ids: vec![],
                        age_seconds: 5,
                        estimated_cost_microunits: 1,
                        sensitivity: "internal".into(),
                    },
                )],
            ))
            .unwrap();
        assert!(!report.inputs.is_empty());
        assert!(report.window.start_epoch < report.window.end_epoch);
        assert!(report.coverage.ratio > 0.0);
        assert!(!report.evidence.is_empty());
        assert!(!report.limitations.is_empty());
        assert_eq!(report.state, MeasureState::Verified);
    }

    #[test]
    fn typed_aipl_assurance_binds_to_executable_measure_contract() {
        let assurance: Assurance = serde_json::from_value(json!({
            "id": "revocation_performance",
            "claimIds": ["revocation_claim"],
            "verifier": {"principalId":"security_operations","charterId":"security_charter","delegationChain":[]},
            "requiredEvidence": [{"kind":"observation","required":true,"maximumAgeSeconds":300,"verifierId":"reference-independent-verifier"}],
            "sourceMap": {"sourceId":"examples/v2/e12/revocation-performance.assurance.aipl","start":{"offset":0,"line":1,"column":1},"end":{"offset":320,"line":12,"column":2}}
        })).unwrap();
        let binding = AssuranceMeasureBinding {
            schema_version: "aipc.assurance-measure-binding.v2".into(),
            assurance_id: "revocation_performance".into(),
            claim_ids: vec!["revocation_claim".into()],
            measure_ids: vec![MeasureId::RevocationLatency],
            measurement_window_seconds: 86_400,
            thresholds: vec![ThresholdAction {
                id: "p95".into(),
                condition: "p95 <= 5s".into(),
                action: "suspend high_impact_charters".into(),
            }],
            evidence_source_ids: vec!["independent_runtime_observation".into()],
            action_on_failure: vec!["notify security_operations".into()],
            source_identity: AssuranceSourceIdentity {
                source_id: "examples/v2/e12/revocation-performance.assurance.aipl".into(),
                start_offset: 0,
                end_offset: 320,
            },
        };
        assert!(validate_assurance_binding(&assurance, &binding).is_ok());
    }

    #[test]
    fn siem_mappings_preserve_event_and_evidence_identity() {
        let telemetry = event(
            "siem",
            GovernanceSignal::GovernanceHashChain {
                subject_id: "policy".into(),
                normative_hash: "a".into(),
                compiled_hash: "a".into(),
                deployed_hash: "a".into(),
                observed_hash: "a".into(),
            },
        );
        for target in [
            SiemTarget::OpenTelemetryLogs,
            SiemTarget::ElasticCommonSchema,
            SiemTarget::Ocsf,
        ] {
            let mapped = map_telemetry_to_siem(&telemetry, target);
            assert_eq!(mapped.original_event_id, telemetry.event_id);
            assert_eq!(mapped.original_schema_version, TELEMETRY_PROTOCOL_VERSION);
            assert!(
                mapped
                    .fields
                    .iter()
                    .any(|field| field.value == json!(telemetry.evidence_ids))
            );
        }
    }
}
