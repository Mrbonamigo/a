use std::{fs, path::PathBuf};

use aipc_measurement::{
    CORE_MEASURE_COUNT, GovernanceSignal, MeasureId, MeasureReport, MeasureState,
    MeasurementEngine, MeasurementRequest, MeasurementWindow, SiemTarget, SourceClass,
    TELEMETRY_PROTOCOL_VERSION, TelemetryEvent, Traceability, core_measure_catalog,
    map_telemetry_to_siem,
};
use serde::Serialize;
use serde_json::{Value, json};

const START: i64 = 1_786_118_400;
const END: i64 = 1_786_204_800;

fn main() {
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let repo = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .ok_or("usage: e12_evidence_generator <repository root>")?;
    let evidence_root = repo.join("release/evidence/e12");
    let dataset_root = repo.join("examples/v2/e12/datasets");
    let catalog_root = repo.join("catalog/measures");
    fs::create_dir_all(&evidence_root).map_err(text)?;
    fs::create_dir_all(&dataset_root).map_err(text)?;
    fs::create_dir_all(&catalog_root).map_err(text)?;

    let catalog = core_measure_catalog();
    if catalog.len() != CORE_MEASURE_COUNT {
        return Err("Core 13 catalog cardinality failure".into());
    }
    for locale in ["pt-BR", "en-US"] {
        let measures: Vec<Value> = catalog
            .iter()
            .map(|contract| {
                let (name, definition) = if locale == "pt-BR" {
                    (
                        &contract.display_name.pt_br,
                        &contract.normative_definition.pt_br,
                    )
                } else {
                    (
                        &contract.display_name.en_us,
                        &contract.normative_definition.en_us,
                    )
                };
                json!({
                    "measureId": contract.measure_id,
                    "version": contract.version,
                    "displayName": name,
                    "normativeDefinition": definition,
                    "unit": contract.unit,
                    "formula": contract.formula,
                    "sourceSignals": contract.source_signals,
                    "requiredEvidence": contract.required_evidence,
                    "verifierClass": contract.verifier_class,
                    "defaultWindowSeconds": contract.default_window_seconds,
                    "maximumFreshnessSeconds": contract.maximum_freshness_seconds,
                    "minimumObservations": contract.minimum_observations,
                    "minimumCoverage": contract.minimum_coverage,
                    "knownLimitations": contract.known_limitations,
                    "unknownConditions": contract.unknown_conditions,
                    "antiGamingRules": contract.anti_gaming_rules,
                    "owner": contract.owner,
                    "escalation": contract.escalation,
                    "expirySeconds": contract.expiry_seconds,
                    "thresholdActions": contract.threshold_actions
                })
            })
            .collect();
        write_json(
            catalog_root.join(format!("core-13.{locale}.json")),
            &json!({"schemaVersion":"aipc.measure-catalog.v2","locale":locale,"measureCount":measures.len(),"measures":measures}),
        )?;
    }
    write_json(evidence_root.join("core-13-contracts.json"), &catalog)?;

    let engine = MeasurementEngine;
    let mut requests = Vec::new();
    let mut reports = Vec::new();
    for contract in &catalog {
        let request = synthetic_request(contract.measure_id);
        let report = engine.evaluate(&request).map_err(text)?;
        assert_gate_fields(&report)?;
        requests.push(request);
        reports.push(report);
    }
    write_json(
        dataset_root.join("core-13-synthetic-input.json"),
        &json!({"schemaVersion":"aipc.measurement-dataset.v2","datasetId":"core-13-synthetic","requests":requests}),
    )?;
    write_json(
        evidence_root.join("core-13-synthetic-reports.json"),
        &json!({"schemaVersion":"aipc.measurement-results.v2","reportCount":reports.len(),"reports":reports}),
    )?;

    let replay_request = synthetic_request(MeasureId::GovernanceDrift);
    let replay_first = engine.evaluate(&replay_request).map_err(text)?;
    let replay_second = engine.evaluate(&replay_request).map_err(text)?;
    let replay_identical = replay_first == replay_second;
    write_json(
        dataset_root.join("governance-drift-replay.json"),
        &json!({"schemaVersion":"aipc.measurement-replay-dataset.v2","request":replay_request,"expectedReport":replay_first}),
    )?;
    write_json(
        evidence_root.join("replay-verification.json"),
        &json!({"schemaVersion":"aipc.e12.replay-verification.v1","identical":replay_identical,"first":replay_first,"second":replay_second}),
    )?;

    let unknown_requests = unknown_cases();
    let mut unknown_reports = Vec::new();
    for request in &unknown_requests {
        let report = engine.evaluate(request).map_err(text)?;
        if report.state == MeasureState::Verified {
            return Err(format!(
                "unknown case {} became verified",
                request.request_id
            ));
        }
        assert_gate_fields(&report)?;
        unknown_reports.push(report);
    }
    write_json(
        dataset_root.join("unknown-and-anti-gaming-input.json"),
        &json!({"schemaVersion":"aipc.measurement-dataset.v2","datasetId":"unknown-and-anti-gaming","requests":unknown_requests}),
    )?;
    write_json(
        evidence_root.join("unknown-and-anti-gaming-report.json"),
        &json!({
            "schemaVersion":"aipc.e12.unknown-anti-gaming.v1",
            "caseCount":unknown_reports.len(),
            "verifiedCaseCount":unknown_reports.iter().filter(|report| report.state == MeasureState::Verified).count(),
            "allUnknownConditionsNonVerified":unknown_reports.iter().all(|report| report.state != MeasureState::Verified),
            "reports":unknown_reports
        }),
    )?;

    for locale in ["pt-BR", "en-US"] {
        let panels: Vec<Value> = catalog
            .iter()
            .map(|contract| {
                let title = if locale == "pt-BR" {
                    &contract.display_name.pt_br
                } else {
                    &contract.display_name.en_us
                };
                json!({"panelId":format!("panel:{:?}",contract.measure_id).to_lowercase(),"measureId":contract.measure_id,"title":title,"showInputs":true,"showWindow":true,"showCoverage":true,"showEvidence":true,"showLimitations":true,"showState":true})
            })
            .collect();
        let dashboard = json!({
            "schemaVersion":"aipc.measure-dashboard-data.v2",
            "dashboardId":format!("core-13:{locale}"),
            "locale":locale,
            "generatedAtEpoch":END,
            "stateVector":{
                "schemaVersion":"aipc.measure-state-vector.v2",
                "vectorId":"state-vector:core-13-synthetic",
                "scopeId":"reference-environment",
                "generatedAtEpoch":END,
                "dimensions":reports,
                "limitations":["Synthetic reference data demonstrates contracts and states; it is not a production environment claim."]
            },
            "panels":panels,
            "annotations":[
                if locale == "pt-BR" { "Vetor de estados por dimensão; não existe pontuação agregada." } else { "State vector by dimension; no aggregate score exists." },
                if locale == "pt-BR" { "Unknown nunca é exibido como verified." } else { "Unknown is never displayed as verified." }
            ]
        });
        let encoded = serde_json::to_string(&dashboard).map_err(text)?;
        if encoded.contains("governanceScore") || encoded.contains("aggregateScore") {
            return Err("dashboard contains forbidden aggregate score field".into());
        }
        write_json(
            evidence_root.join(format!("sample-dashboard.{locale}.json")),
            &dashboard,
        )?;
    }

    write_json(
        evidence_root.join("formulas-limitations-threshold-actions.json"),
        &json!({
            "schemaVersion":"aipc.e12.measure-disclosures.v1",
            "measures":catalog.iter().map(|contract| json!({
                "measureId":contract.measure_id,
                "formula":contract.formula,
                "limitations":contract.known_limitations,
                "unknownConditions":contract.unknown_conditions,
                "thresholdActions":contract.threshold_actions,
                "antiGamingRules":contract.anti_gaming_rules
            })).collect::<Vec<_>>()
        }),
    )?;

    let siem_event = telemetry(
        MeasureId::GovernanceDrift,
        0,
        "event:siem-mapping-reference".into(),
    );
    let siem_records = [
        SiemTarget::OpenTelemetryLogs,
        SiemTarget::ElasticCommonSchema,
        SiemTarget::Ocsf,
    ]
    .into_iter()
    .map(|target| map_telemetry_to_siem(&siem_event, target))
    .collect::<Vec<_>>();
    write_json(
        evidence_root.join("siem-mapping-samples.json"),
        &json!({"schemaVersion":"aipc.e12.siem-mapping-samples.v1","sourceEvent":siem_event,"records":siem_records}),
    )?;

    let states: Vec<MeasureState> = reports.iter().map(|report| report.state).collect();
    let gate = reports.len() == CORE_MEASURE_COUNT
        && replay_identical
        && states.contains(&MeasureState::Verified)
        && states.contains(&MeasureState::Violated)
        && states.contains(&MeasureState::Degraded)
        && states.contains(&MeasureState::Unproven)
        && unknown_reports
            .iter()
            .all(|report| report.state != MeasureState::Verified);
    println!(
        "{}",
        serde_json::to_string(&json!({"ok":gate,"coreMeasures":reports.len(),"unknownCases":unknown_reports.len(),"replayIdentical":replay_identical})).map_err(text)?
    );
    if !gate {
        return Err("E12 evidence generation gate failed".into());
    }
    Ok(())
}

fn synthetic_request(id: MeasureId) -> MeasurementRequest {
    let count = if id == MeasureId::RevocationLatency {
        1000
    } else {
        1
    };
    let events = (0..count)
        .map(|index| telemetry(id, index, format!("event:{id:?}:{index}")))
        .collect();
    MeasurementRequest {
        request_id: format!("synthetic:{id:?}").to_lowercase(),
        measure_id: id,
        window: MeasurementWindow {
            start_epoch: START,
            end_epoch: END,
        },
        expected_observations: count,
        minimum_coverage_override: Some(1.0),
        not_applicable_reason: None,
        events,
    }
}

fn telemetry(id: MeasureId, index: u64, event_id: String) -> TelemetryEvent {
    TelemetryEvent {
        schema_version: TELEMETRY_PROTOCOL_VERSION.into(),
        event_id,
        source_id: format!("source:{id:?}").to_lowercase(),
        source_class: source_class(id),
        observed_at_epoch: END - 10,
        collected_at_epoch: END - 5,
        evidence_ids: vec![format!("evidence:{id:?}:{index}").to_lowercase()],
        integrity_verified: true,
        signal: signal(id, index),
    }
}

fn source_class(id: MeasureId) -> SourceClass {
    match id {
        MeasureId::AuthorityGap
        | MeasureId::DelegationAmplification
        | MeasureId::AuthorityBlastRadius => SourceClass::AuthorityService,
        MeasureId::PurposeDrift => SourceClass::DecisionRuntime,
        MeasureId::BypassSurface | MeasureId::ControlOrphan | MeasureId::RevocationLatency => {
            SourceClass::IndependentCollector
        }
        MeasureId::ProofGap | MeasureId::EvidenceOrphan | MeasureId::AssuranceFreshness => {
            SourceClass::EvidenceLedger
        }
        MeasureId::ExceptionDebt => SourceClass::HumanRegistry,
        MeasureId::GovernanceDrift => SourceClass::DeploymentAttestor,
        MeasureId::RedressGap => SourceClass::IncidentService,
    }
}

fn signal(id: MeasureId, index: u64) -> GovernanceSignal {
    match id {
        MeasureId::AuthorityGap => GovernanceSignal::AuthorityCapability {
            principal_id: "agent:reference".into(),
            capability: "payment.execute".into(),
            justified: false,
            reachable: true,
            consequence: "financial_transfer".into(),
        },
        MeasureId::DelegationAmplification => GovernanceSignal::DelegationGrant {
            delegator_id: "principal:owner".into(),
            delegate_id: "agent:reference".into(),
            capability: "ledger.read".into(),
            delegator_effective: true,
            signed: true,
            chain_depth: 1,
            expires_at_epoch: END + 3600,
        },
        MeasureId::PurposeDrift => GovernanceSignal::ActionPurposeTrace {
            action_id: "action:review".into(),
            declared_purpose: "Review reconciliation".into(),
            traceability: Traceability::WeaklyTraceable,
            outcome: "reviewed".into(),
        },
        MeasureId::BypassSurface => GovernanceSignal::EnforcementPath {
            path_id: "gateway:reference".into(),
            effect: "permit".into(),
            sensitive: true,
            declared_enforcement_point: true,
            reachable: true,
            tested: true,
        },
        MeasureId::ControlOrphan => GovernanceSignal::ControlBinding {
            claim_id: "claim:control".into(),
            enforcement_point_id: None,
            deployed: false,
            runtime_observed: false,
        },
        MeasureId::ProofGap => GovernanceSignal::ClaimEvidence {
            claim_id: "claim:proof".into(),
            required_evidence_type: "independent_observation".into(),
            evidence_id: None,
            valid: false,
            fresh: false,
            compatible_verifier: false,
        },
        MeasureId::EvidenceOrphan => GovernanceSignal::EvidenceLink {
            evidence_id: "evidence:orphan".into(),
            claim_ids: vec![],
            control_ids: vec![],
            incident_ids: vec![],
            obligation_ids: vec![],
            age_seconds: 7200,
            estimated_cost_microunits: 100,
            sensitivity: "confidential".into(),
        },
        MeasureId::ExceptionDebt => GovernanceSignal::ExceptionExposure {
            exception_id: "exception:high".into(),
            scope_weight: 2.0,
            impact_weight: 3.0,
            duration_hours: 48.0,
            recurrence_count: 2,
            evidence_deficit: 0.5,
            expires_at_epoch: END + 3600,
        },
        MeasureId::GovernanceDrift => GovernanceSignal::GovernanceHashChain {
            subject_id: "policy:stable".into(),
            normative_hash: "sha256:equal".into(),
            compiled_hash: "sha256:equal".into(),
            deployed_hash: "sha256:equal".into(),
            observed_hash: "sha256:equal".into(),
        },
        MeasureId::RevocationLatency => GovernanceSignal::RevocationObservation {
            revocation_id: format!("revocation:{index}"),
            issued_at_epoch_ms: 1_000_000,
            last_effective_action_epoch_ms: 1_004_000,
            enforcement_acknowledged: true,
            independently_observed: true,
        },
        MeasureId::AuthorityBlastRadius => GovernanceSignal::BlastRadiusObservation {
            subject_id: "agent:reference".into(),
            resource_count: 12,
            people_count: 2,
            data_classes: vec!["confidential".into()],
            financial_exposure_microunits: 250_000,
            irreversible_action_count: 1,
            downstream_agent_count: 3,
        },
        MeasureId::RedressGap => GovernanceSignal::RedressObservation {
            incident_id: "incident:reference".into(),
            consequences_requiring_correction: 3,
            mechanisms_available: 2,
            reversible_count: 2,
            affected_party_notified: false,
            appeal_available: true,
            compensation_available: true,
            owner_assigned: true,
            closure_evidence_id: None,
        },
        MeasureId::AssuranceFreshness => GovernanceSignal::AssuranceEvidenceStatus {
            claim_id: "claim:freshness".into(),
            evidence_id: "evidence:freshness".into(),
            evidence_observed_at_epoch: END - 100,
            evidence_expires_at_epoch: END + 200,
            dependency_hash_valid: true,
            verifier_active: true,
            policy_version_current: true,
        },
    }
}

fn unknown_cases() -> Vec<MeasurementRequest> {
    let empty = MeasurementRequest {
        request_id: "unknown:no-input".into(),
        measure_id: MeasureId::AuthorityGap,
        window: MeasurementWindow {
            start_epoch: START,
            end_epoch: END,
        },
        expected_observations: 10,
        minimum_coverage_override: Some(0.95),
        not_applicable_reason: None,
        events: vec![],
    };
    let mut low = synthetic_request(MeasureId::AuthorityGap);
    low.request_id = "unknown:low-coverage".into();
    low.expected_observations = 10;
    let mut no_evidence = synthetic_request(MeasureId::DelegationAmplification);
    no_evidence.request_id = "unknown:no-evidence".into();
    no_evidence.events[0].evidence_ids.clear();
    let mut replay = synthetic_request(MeasureId::AuthorityGap);
    replay.request_id = "unknown:conflicting-replay".into();
    let mut conflicting = replay.events[0].clone();
    conflicting.signal = GovernanceSignal::AuthorityCapability {
        principal_id: "agent:reference".into(),
        capability: "different".into(),
        justified: true,
        reachable: true,
        consequence: "different".into(),
    };
    replay.events.push(conflicting);
    let mut wrong = synthetic_request(MeasureId::AuthorityGap);
    wrong.request_id = "unknown:wrong-kind".into();
    wrong.events[0].signal = signal(MeasureId::RedressGap, 0);
    let mut integrity = synthetic_request(MeasureId::AuthorityGap);
    integrity.request_id = "unknown:integrity-failure".into();
    integrity.events[0].integrity_verified = false;
    let mut outside = synthetic_request(MeasureId::AuthorityGap);
    outside.request_id = "unknown:outside-window".into();
    outside.events[0].observed_at_epoch = START - 1;
    vec![empty, low, no_evidence, replay, wrong, integrity, outside]
}

fn assert_gate_fields(report: &MeasureReport) -> Result<(), String> {
    if report.schema_version.is_empty()
        || report.inputs.is_empty()
            && report.state != MeasureState::Unknown
            && report.state != MeasureState::NotApplicable
        || report.window.start_epoch >= report.window.end_epoch
        || report.coverage.minimum_required < 0.0
        || report.limitations.is_empty()
        || report.formula.is_empty()
    {
        return Err(format!(
            "measure report gate fields are incomplete: {}",
            report.report_id
        ));
    }
    Ok(())
}

fn write_json(path: PathBuf, value: &impl Serialize) -> Result<(), String> {
    fs::write(path, serde_json::to_vec_pretty(value).map_err(text)?).map_err(text)
}
fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}
