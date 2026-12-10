use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    net::TcpListener,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use aipc_authority::{
    AuthorityGraph, CharterEnvelope, ConstitutionAuthorityPolicy, RevocationRecord,
    VerificationResult,
};
use aipc_decision::{
    BudgetCheck, DecisionEngine, DecisionEnvelope, DecisionPolicy, DecisionRequest,
    DecisionSelfCheck, compute_request_fingerprint, required_budget_checks,
};
use aipc_enforcement::{
    AdapterKind, EnforcementCoordinator, EnforcementOutcome, EnforcementResult, TestAdapter,
};
use aipc_evidence::{
    ArtifactRef, AttestationEnvelope, ClaimRecord, EvidenceEnvelope, EvidenceLedger, EvidenceType,
    IndependentCollector, LedgerCheckpoint, LedgerEntry, ProducerRole, ProofBundle,
    ReferenceIndependentCollector, VerifierTrustStore, evaluate_claim,
    verify_proof_bundle_with_anchor,
};
use aipc_localization::message;
use aipc_measurement::{
    AssuranceMeasureBinding, MeasureReport, MeasurementEngine, MeasurementRequest, TelemetryEvent,
    core_measure_catalog,
};
use aipc_node_core::{
    AuthenticatedSession, HealthReport, NodeConfig, NodeError, PersistedPolicy, PostgresStore,
};
use aipc_protocol::{COMPILE_PROTOCOL_VERSION, CompileRequest, CompileResult, Diagnostic};
use serde::Deserialize;
use serde_json::{Value, json};

mod backend;
mod decisions;
mod evidence;
mod http;
mod mcp;
#[cfg(test)]
mod tests;

use backend::*;
use decisions::*;
use evidence::*;
use http::*;
use mcp::*;

const MAX_CONCURRENT_CONNECTIONS: usize = 64;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_HEADER_COUNT: usize = 64;
const MAX_BODY_BYTES: usize = 1_048_576;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_DEADLINE: Duration = Duration::from_secs(10);

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let command = arguments.first().map_or("help", String::as_str);
    let result = match command {
        "compile-json" => {
            compile_json(false);
            Ok(())
        }
        "compile-persist-json" => {
            compile_json(true);
            Ok(())
        }
        "db-migrate" => operational(|store| {
            let directory = arguments.get(1).ok_or("migration directory is required")?;
            print_json(
                &store
                    .migrate(Path::new(directory))
                    .map_err(|error| error.to_string())?,
            );
            Ok(())
        }),
        "health-json" => operational(|store| {
            print_json(&store.health().map_err(|error| error.to_string())?);
            Ok(())
        }),
        "session-create" => operational(|store| {
            let principal = arguments.get(1).ok_or("principal is required")?;
            let token = arguments.get(2).ok_or("token is required")?;
            let expires = arguments
                .get(3)
                .ok_or("expiry epoch is required")?
                .parse::<i64>()
                .map_err(|_| "expiry epoch must be an integer")?;
            let roles: Vec<String> = arguments
                .get(4)
                .map(|raw| {
                    raw.split(',')
                        .map(str::trim)
                        .filter(|role| !role.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let token_hash = store
                .create_session_with_roles(principal, principal, token, expires, &roles)
                .map_err(|error| error.to_string())?;
            print_json(
                &json!({"principalId":principal,"tokenSha256":token_hash,"expiresEpoch":expires,"roles":roles}),
            );
            Ok(())
        }),
        "job-enqueue" => operational(|store| {
            let id = arguments.get(1).ok_or("job id is required")?;
            let kind = arguments.get(2).ok_or("job kind is required")?;
            let payload = arguments.get(3).map_or("{}", String::as_str);
            store
                .enqueue_job(id, kind, payload)
                .map_err(|error| error.to_string())?;
            print_json(&json!({"id":id,"status":"queued"}));
            Ok(())
        }),
        "job-run" => operational(|store| {
            let id = store.run_next_job().map_err(|error| error.to_string())?;
            print_json(&json!({"completedJobId":id}));
            Ok(())
        }),
        "backup-verify" => operational(|store| {
            let path = arguments.get(1).ok_or("backup path is required")?;
            let report = store
                .backup_restore_verify(Path::new(path), "aipc_e08_restore_verify")
                .map_err(|error| error.to_string())?;
            print_json(&report);
            Ok(())
        }),
        "charter-register-json" => operational(|store| {
            let charter: CharterEnvelope = read_stdin_json()?;
            print_json(
                &store
                    .register_charter(&charter, now_epoch())
                    .map_err(|error| error.to_string())?,
            );
            Ok(())
        }),
        "charter-get-json" => operational(|store| {
            let id = arguments.get(1).ok_or("Charter id is required")?;
            print_json(&store.fetch_charter(id).map_err(|error| error.to_string())?);
            Ok(())
        }),
        "charter-revoke-json" => operational(|store| {
            let revocation: RevocationRecord = read_stdin_json()?;
            print_json(
                &store
                    .revoke_charter(&revocation, now_epoch())
                    .map_err(|error| error.to_string())?,
            );
            Ok(())
        }),
        "authority-graph-json" => operational(|store| {
            print_json(&store.authority_graph().map_err(|error| error.to_string())?);
            Ok(())
        }),
        "decision-policy-register-json" => operational(|store| {
            let input: DecisionPolicyRegisterInput = read_stdin_json()?;
            store
                .register_decision_policy(
                    &input.policy,
                    input.source_fingerprint.as_deref(),
                    "aipc-node-cli",
                )
                .map_err(|error| error.to_string())?;
            print_json(&input.policy);
            Ok(())
        }),
        "decision-json" => operational(|store| {
            let input: DecisionApiInput = read_stdin_json()?;
            let engine = decision_engine()?;
            print_json(&issue_decision(store, &engine, input).map_err(|error| error.message)?);
            Ok(())
        }),
        "decision-trace-json" => operational(|store| {
            let id = arguments.get(1).ok_or("decision id is required")?;
            let decision = store
                .fetch_decision(id)
                .map_err(|error| error.to_string())?
                .ok_or("decision is unknown")?;
            let self_check = store
                .fetch_decision_self_check(id)
                .map_err(|error| error.to_string())?;
            let enforcement = store
                .fetch_enforcement(id)
                .map_err(|error| error.to_string())?;
            print_json(&json!({
                "schemaVersion": "aipc.decision-trace.v2",
                "sourceIdentity": {
                    "policyHash": decision.policy_hash,
                    "decisionId": decision.decision_id
                },
                "decision": decision,
                "selfCheck": self_check,
                "enforcement": enforcement
            }));
            Ok(())
        }),
        "enforce-json" => operational(|store| {
            let input: EnforcementApiInput = read_stdin_json()?;
            let mut coordinator =
                EnforcementCoordinator::with_verifier(decision_engine()?.verifier().clone());
            print_json(
                &enforce_decision(store, &mut coordinator, input).map_err(|error| error.message)?,
            );
            Ok(())
        }),
        "evidence-collect-json" => operational(|store| {
            let input: EvidenceCollectInput = read_stdin_json()?;
            print_json(&collect_evidence(
                store,
                "reference-independent-collector",
                input,
            )?);
            Ok(())
        }),
        "evidence-append-json" => operational(|store| {
            let input: EvidenceAppendInput = read_stdin_json()?;
            print_json(&append_evidence_input(store, input)?);
            Ok(())
        }),
        "evidence-attest-json" => operational(|store| {
            let attestation: AttestationEnvelope = read_stdin_json()?;
            print_json(&verify_and_persist_attestation_by_id(store, attestation)?);
            Ok(())
        }),
        "claim-register-json" => operational(|store| {
            let claim: ClaimRecord = read_stdin_json()?;
            store
                .persist_claim(&claim)
                .map_err(|error| error.to_string())?;
            print_json(&claim);
            Ok(())
        }),
        "claim-evaluate-json" => operational(|store| {
            let id = arguments.get(1).ok_or("claim id is required")?;
            print_json(&evaluate_registered_claim(store, id)?);
            Ok(())
        }),
        "proof-bundle-json" => operational(|store| {
            let id = arguments.get(1).ok_or("claim id is required")?;
            print_json(&build_and_verify_bundle(store, id)?);
            Ok(())
        }),
        "proof-bundle-verify-json" => verify_bundle_command(arguments.get(1).map(String::as_str)),
        "measure-catalog-json" => {
            print_json(&core_measure_catalog());
            Ok(())
        }
        "telemetry-append-json" => operational(|store| {
            let event: TelemetryEvent = read_stdin_json()?;
            store
                .persist_telemetry(&event)
                .map_err(|error| error.to_string())?;
            print_json(&event);
            Ok(())
        }),
        "measure-evaluate-json" => operational(|store| {
            let request: MeasurementRequest = read_stdin_json()?;
            print_json(&evaluate_measurement(store, request)?);
            Ok(())
        }),
        "measure-report-json" => operational(|store| {
            let id = arguments.get(1).ok_or("measure report id is required")?;
            print_json(
                &store
                    .fetch_measure_report(id)
                    .map_err(|error| error.to_string())?,
            );
            Ok(())
        }),
        "assurance-binding-register-json" => operational(|store| {
            let binding: AssuranceMeasureBinding = read_stdin_json()?;
            register_assurance_binding(store, &binding)?;
            print_json(&binding);
            Ok(())
        }),
        "serve" => serve(),
        "version" | "--version" => {
            println!(
                "aipc-node {} ({COMPILE_PROTOCOL_VERSION}; PostgreSQL system of record)",
                env!("CARGO_PKG_VERSION")
            );
            Ok(())
        }
        _ => {
            let locale = std::env::var("AIPC_LOCALE").unwrap_or_else(|_| "en-US".into());
            eprintln!("{}", message(&locale, "cli", "usage", &[]));
            Err("unknown command".into())
        }
    };
    if let Err(error) = result {
        eprintln!("{error}");
        std::process::exit(64);
    }
}

fn operational(action: impl FnOnce(&PostgresStore) -> Result<(), String>) -> Result<(), String> {
    let config = NodeConfig::from_env().map_err(|error| error.to_string())?;
    let store = PostgresStore::new(config).map_err(|error| error.to_string())?;
    action(&store)
}

fn compile_json(persist: bool) {
    let mut input = String::new();
    if let Err(error) = io::stdin().read_to_string(&mut input) {
        write_failure("node-read", "AIPC-NODE-0001", &error.to_string(), 74);
        return;
    }
    let normalized_input = input.trim_start_matches('\u{feff}');
    let request: CompileRequest = match serde_json::from_str(normalized_input) {
        Ok(request) => request,
        Err(error) => {
            write_failure("node-json", "AIPC-NODE-0002", &error.to_string(), 65);
            return;
        }
    };
    let result = aipl_compiler::compile(&request);
    if persist && result.ok {
        // Same gate as POST /v2/compile/persist: failing scenarios block deployment.
        match scenario_report(&request) {
            Ok(report) if report.ok => {}
            Ok(report) => {
                let failed: Vec<&str> = report
                    .scenarios
                    .iter()
                    .filter(|scenario| !scenario.passed)
                    .map(|scenario| scenario.id.as_str())
                    .collect();
                eprintln!(
                    "refusing to persist: {} scenario(s) failed: {}",
                    report.failed,
                    failed.join(", ")
                );
                print_json(&report);
                std::process::exit(65);
            }
            Err(error) => {
                eprintln!("{}", error.message);
                std::process::exit(65);
            }
        }
        let store = NodeConfig::from_env()
            .and_then(PostgresStore::new)
            .unwrap_or_else(|error| {
                eprintln!("{error}");
                std::process::exit(75);
            });
        store
            .persist_compilation(&request, &result)
            .unwrap_or_else(|error| {
                eprintln!("{error}");
                std::process::exit(75);
            });
    }
    print_json(&result);
}

fn serve() -> Result<(), String> {
    let config = NodeConfig::from_env().map_err(|error| error.to_string())?;
    let tls = listener_tls(&config.bind)?;
    let listener = TcpListener::bind(&config.bind).map_err(|error| error.to_string())?;
    let store = Arc::new(PostgresStore::new(config).map_err(|error| error.to_string())?);
    let engine = Arc::new(decision_engine()?);
    let enforcement = Arc::new(Mutex::new(EnforcementCoordinator::with_verifier(
        engine.verifier().clone(),
    )));
    serve_listener(listener, tls, store, enforcement, engine)
}

fn serve_listener<B: NodeBackend + 'static>(
    listener: TcpListener,
    tls: Option<Arc<rustls::ServerConfig>>,
    backend: Arc<B>,
    enforcement: Arc<Mutex<EnforcementCoordinator>>,
    engine: Arc<DecisionEngine>,
) -> Result<(), String> {
    let active_connections = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        match stream {
            Ok(mut stream) => {
                // Timeouts bound every read and write, including the TLS handshake.
                if stream.set_read_timeout(Some(IO_TIMEOUT)).is_err()
                    || stream.set_write_timeout(Some(IO_TIMEOUT)).is_err()
                {
                    continue;
                }
                let Some(guard) = ConnectionGuard::try_acquire(&active_connections) else {
                    // Over capacity. A TLS client gets a closed connection: answering
                    // would require spending a handshake on a request we are shedding.
                    if tls.is_none() {
                        let _ = http_response(
                            &mut stream,
                            503,
                            r#"{"error":"service_unavailable","detail":"max concurrent connections reached"}"#,
                        );
                    }
                    continue;
                };
                let backend = Arc::clone(&backend);
                let enforcement = Arc::clone(&enforcement);
                let engine = Arc::clone(&engine);
                let tls = tls.clone();
                thread::spawn(move || {
                    let _guard = guard;
                    match tls {
                        None => {
                            serve_connection(backend.as_ref(), &enforcement, &engine, &mut stream)
                        }
                        Some(config) => {
                            let Ok(session) = rustls::ServerConnection::new(config) else {
                                return;
                            };
                            let mut secure = rustls::StreamOwned::new(session, stream);
                            serve_connection(backend.as_ref(), &enforcement, &engine, &mut secure);
                            secure.conn.send_close_notify();
                            let _ = secure.flush();
                        }
                    }
                });
            }
            Err(error) => eprintln!("connection error: {error}"),
        }
    }
    Ok(())
}

fn serve_connection<B: NodeBackend>(
    backend: &B,
    enforcement: &Mutex<EnforcementCoordinator>,
    engine: &DecisionEngine,
    stream: &mut dyn Connection,
) {
    if let Err(error) = handle_http(backend, enforcement, engine, stream) {
        let _ = http_response(
            stream,
            error.status,
            &json!({"error": error.message}).to_string(),
        );
    }
}

fn handle_http<B: NodeBackend>(
    backend: &B,
    enforcement: &Mutex<EnforcementCoordinator>,
    engine: &DecisionEngine,
    stream: &mut dyn Connection,
) -> Result<(), ApiError> {
    let deadline = Instant::now() + REQUEST_DEADLINE;

    let head = read_http_headers(stream, deadline)?;
    if head.method == "GET" && head.path == "/health" {
        if head.content_length > 0 {
            return Err(ApiError::bad_request("GET /health must not include a body"));
        }
        let health = backend.health().map_err(map_node_error)?;
        return http_response(stream, 200, &serde_json::to_string(&health).unwrap())
            .map_err(|error| ApiError::internal(error.to_string()));
    }

    let token = head
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .and_then(|(_, value)| value.strip_prefix("Bearer "));
    let session = match token {
        Some(value) if !value.trim().is_empty() => {
            backend.validate_session(value).map_err(map_node_error)?
        }
        _ => None,
    };
    let Some(session) = session else {
        return http_response(stream, 401, r#"{"error":"unauthorized"}"#)
            .map_err(|error| ApiError::internal(error.to_string()));
    };

    let body = read_http_body(stream, head.initial_body, head.content_length, deadline)?;
    let request = HttpRequest {
        method: head.method,
        path: head.path,
        body,
    };

    match (request.method.as_str(), request.path.as_str()) {
        ("POST", "/v2/compile/persist") => {
            require_any_role(&session, &["policy_admin", "operator"])?;
            let compile_request: CompileRequest = parse_json(&request.body)?;
            let result = aipl_compiler::compile(&compile_request);
            if result.ok {
                // A policy whose own scenarios fail is not deployable: the author's
                // stated expectations and the production evaluator disagree.
                let report = scenario_report(&compile_request)?;
                if !report.ok {
                    return http_json(stream, 422, &report);
                }
                backend
                    .persist_compilation(&compile_request, &result)
                    .map_err(map_node_error)?;
            }
            http_json(stream, 200, &result)
        }
        ("POST", "/v2/compile/test") => {
            require_any_role(&session, &["policy_admin", "operator", "auditor"])?;
            let compile_request: CompileRequest = parse_json(&request.body)?;
            let result = aipl_compiler::compile(&compile_request);
            if !result.ok {
                return http_json(stream, 422, &result);
            }
            http_json(stream, 200, &scenario_report(&compile_request)?)
        }
        ("POST", "/v2/decision-policies") => {
            require_any_role(&session, &["policy_admin", "operator"])?;
            let input: DecisionPolicyRegisterInput = parse_json(&request.body)?;
            backend
                .register_decision_policy(
                    &input.policy,
                    input.source_fingerprint.as_deref(),
                    &session.principal_id,
                )
                .map_err(map_node_error)?;
            http_json(stream, 201, &input.policy)
        }
        ("POST", "/v2/jobs") => {
            require_any_role(&session, &["policy_admin", "operator"])?;
            let job: JobRequest = parse_json(&request.body)?;
            backend
                .enqueue_job(&job.id, &job.kind, &job.payload.to_string())
                .map_err(map_node_error)?;
            http_json(stream, 202, &json!({"id":job.id,"status":"queued"}))
        }
        ("POST", "/v2/jobs/run") => {
            require_any_role(&session, &["policy_admin", "operator"])?;
            let id = backend.run_next_job().map_err(map_node_error)?;
            http_json(stream, 200, &json!({"completedJobId":id}))
        }
        ("GET", path) if path.starts_with("/v2/policies/") => {
            require_any_role(
                &session,
                &["auditor", "policy_admin", "charter_authority", "operator"],
            )?;
            let fingerprint = &path["/v2/policies/".len()..];
            match backend
                .fetch_policy_compile_result(fingerprint)
                .map_err(map_node_error)?
            {
                Some(value) => http_response(stream, 200, &value),
                None => http_response(stream, 404, r#"{"error":"not_found"}"#),
            }
            .map_err(|error| ApiError::internal(error.to_string()))
        }
        ("POST", "/v2/charters") => {
            require_any_role(&session, &["charter_authority"])?;
            let charter: CharterEnvelope = parse_json(&request.body)?;
            let verification = backend
                .register_charter(&charter, now_epoch())
                .map_err(map_node_error)?;
            let status = if verification.verifiable { 201 } else { 422 };
            http_json(stream, status, &verification)
        }
        ("GET", "/v2/authority/graph") => {
            require_any_role(
                &session,
                &["auditor", "policy_admin", "charter_authority", "operator"],
            )?;
            let graph = backend.authority_graph().map_err(map_node_error)?;
            http_json(stream, 200, &graph)
        }
        ("GET", path) if path.starts_with("/v2/charters/") && !path.ends_with("/revoke") => {
            let id = &path["/v2/charters/".len()..];
            let has_global_read =
                session.has_any_role(&["auditor", "policy_admin", "charter_authority", "operator"]);
            match backend.fetch_charter(id).map_err(map_node_error)? {
                Some(value) => {
                    let is_owner = value.draft.principal.id == session.principal_id
                        || value.draft.owner_id.as_deref() == Some(session.principal_id.as_str())
                        || value.draft.sponsor_id.as_deref() == Some(session.principal_id.as_str());
                    if !has_global_read && !is_owner {
                        return Err(ApiError::forbidden("forbidden"));
                    }
                    http_json(stream, 200, &value)
                }
                None => {
                    if !has_global_read {
                        return Err(ApiError::forbidden("forbidden"));
                    }
                    http_response(stream, 404, r#"{"error":"not_found"}"#)
                        .map_err(|error| ApiError::internal(error.to_string()))
                }
            }
        }
        ("POST", path) if path.starts_with("/v2/charters/") && path.ends_with("/revoke") => {
            let id = &path["/v2/charters/".len()..path.len() - "/revoke".len()];
            let revocation: RevocationRecord = parse_json(&request.body)?;
            let target_charter = backend.fetch_charter(id).map_err(map_node_error)?;
            let authorized_role = session.has_role("charter_authority")
                || target_charter.as_ref().is_some_and(|charter| {
                    charter.draft.owner_id.as_deref() == Some(session.principal_id.as_str())
                        || charter.draft.sponsor_id.as_deref()
                            == Some(session.principal_id.as_str())
                });
            if !authorized_role || revocation.issuer_id != session.principal_id {
                return Err(ApiError::forbidden("forbidden"));
            }
            if revocation.subject_id != id {
                return Err(ApiError::unprocessable("subject_mismatch"));
            }
            let charter = backend
                .revoke_charter(&revocation, now_epoch())
                .map_err(map_node_error)?;
            http_json(stream, 200, &charter)
        }
        ("POST", "/v2/decisions") => {
            let input: DecisionApiInput = parse_json(&request.body)?;
            let allowed = session.has_role("enforcement_gateway")
                || (session.has_role("agent")
                    && input.request.principal_id == session.principal_id);
            if !allowed {
                return Err(ApiError::forbidden("forbidden"));
            }
            let output = issue_decision(backend, engine, input)?;
            http_json(stream, 201, &output)
        }
        ("POST", "/v2/mcp/tool-calls") => {
            // Only a gateway speaks for agents here: the call names the principal.
            require_any_role(&session, &["enforcement_gateway"])?;
            let call: McpToolCallInput = parse_json(&request.body)?;
            let output = decide_mcp_tool_call(backend, engine, call)?;
            http_json(stream, 201, &output)
        }
        ("GET", "/v2/decision-keys") => {
            // Public verification material only; any authenticated party may read it.
            let body = match engine.verifier() {
                aipc_decision::DecisionVerifier::Hybrid(trust) => json!({
                    "signerId": engine.signer_id,
                    "activeKeyIds": engine.signing_key_ids(),
                    "signatureScheme": aipc_decision::SIGNATURE_SCHEME_HYBRID,
                    "signatureDomain": aipc_decision::DECISION_SIGNATURE_DOMAIN,
                    "trust": trust,
                }),
                aipc_decision::DecisionVerifier::Hmac(_) => json!({
                    "signerId": engine.signer_id,
                    "signatureScheme": aipc_decision::SIGNATURE_SCHEME_HMAC,
                    "trust": Value::Null,
                }),
            };
            http_json(stream, 200, &body)
        }
        ("POST", "/v2/enforcement/reference") => {
            require_any_role(&session, &["enforcement_gateway"])?;
            let input: EnforcementApiInput = parse_json(&request.body)?;
            let output = enforce_decision_locked(backend, enforcement, input)?;
            http_json(stream, 200, &output)
        }
        ("POST", "/v2/evidence/collect") => {
            require_any_role(&session, &["independent_verifier", "operator"])?;
            let input: EvidenceCollectInput = parse_json(&request.body)?;
            let output = collect_evidence(backend, &session.principal_id, input)
                .map_err(ApiError::unprocessable)?;
            http_json(stream, 201, &output)
        }
        ("POST", "/v2/evidence") => {
            let input: EvidenceAppendInput = parse_json(&request.body)?;
            if input.producer_id != session.principal_id {
                return Err(ApiError::forbidden(
                    "producer_id must match authenticated principal",
                ));
            }
            let role_ok = match input.producer_role {
                ProducerRole::DecisionEngine | ProducerRole::EnforcementComponent => {
                    session.has_any_role(&["enforcement_gateway", "operator"])
                }
                ProducerRole::IndependentCollector => {
                    session.has_any_role(&["independent_verifier", "operator"])
                }
                ProducerRole::HumanApprover | ProducerRole::IncidentResponder => {
                    session.has_any_role(&["operator", "auditor", "charter_authority"])
                }
            };
            if !role_ok {
                return Err(ApiError::forbidden("forbidden"));
            }
            let output = append_evidence_input(backend, input).map_err(ApiError::unprocessable)?;
            http_json(stream, 201, &output)
        }
        ("POST", path) if path.starts_with("/v2/evidence/") && path.ends_with("/attest") => {
            require_any_role(&session, &["independent_verifier"])?;
            let evidence_id = &path["/v2/evidence/".len()..path.len() - "/attest".len()];
            let attestation: AttestationEnvelope = parse_json(&request.body)?;
            if attestation.evidence_id != evidence_id {
                return Err(ApiError::unprocessable("evidence_id_mismatch"));
            }
            let entry = backend
                .fetch_evidence(evidence_id)
                .map_err(map_node_error)?
                .ok_or_else(|| ApiError::unprocessable("evidence is not registered"))?;
            if entry.envelope.producer_id == session.principal_id {
                return Err(ApiError::forbidden(
                    "independent verifier cannot attest own evidence",
                ));
            }
            let output = verify_and_persist_attestation(backend, &entry, attestation)
                .map_err(ApiError::unprocessable)?;
            http_json(stream, 201, &output)
        }
        ("POST", "/v2/claims") => {
            require_any_role(&session, &["auditor", "policy_admin"])?;
            let claim: ClaimRecord = parse_json(&request.body)?;
            backend.persist_claim(&claim).map_err(map_node_error)?;
            http_json(stream, 201, &claim)
        }
        ("POST", path) if path.starts_with("/v2/claims/") && path.ends_with("/evaluate") => {
            require_any_role(&session, &["auditor", "policy_admin"])?;
            let id = &path["/v2/claims/".len()..path.len() - "/evaluate".len()];
            let output = evaluate_registered_claim(backend, id).map_err(ApiError::unprocessable)?;
            http_json(stream, 200, &output)
        }
        ("GET", path) if path.starts_with("/v2/proof-bundles/") => {
            require_any_role(
                &session,
                &["auditor", "policy_admin", "charter_authority", "operator"],
            )?;
            let id = &path["/v2/proof-bundles/".len()..];
            let output = build_and_verify_bundle(backend, id).map_err(ApiError::unprocessable)?;
            http_json(stream, 200, &output)
        }
        ("GET", "/v2/measures/catalog") => {
            require_any_role(
                &session,
                &["auditor", "policy_admin", "charter_authority", "operator"],
            )?;
            http_json(stream, 200, &core_measure_catalog())
        }
        ("POST", "/v2/telemetry") => {
            require_any_role(
                &session,
                &["auditor", "policy_admin", "operator", "enforcement_gateway"],
            )?;
            let event: TelemetryEvent = parse_json(&request.body)?;
            backend.persist_telemetry(&event).map_err(map_node_error)?;
            http_json(stream, 201, &event)
        }
        ("POST", "/v2/measures/evaluate") => {
            require_any_role(
                &session,
                &["auditor", "policy_admin", "operator", "enforcement_gateway"],
            )?;
            let input: MeasurementRequest = parse_json(&request.body)?;
            let output = evaluate_measurement(backend, input).map_err(ApiError::unprocessable)?;
            http_json(stream, 201, &output)
        }
        ("GET", path) if path.starts_with("/v2/measure-reports/") => {
            require_any_role(
                &session,
                &["auditor", "policy_admin", "charter_authority", "operator"],
            )?;
            let id = &path["/v2/measure-reports/".len()..];
            match backend.fetch_measure_report(id).map_err(map_node_error)? {
                Some(value) => http_json(stream, 200, &value),
                None => http_response(stream, 404, r#"{"error":"not_found"}"#)
                    .map_err(|error| ApiError::internal(error.to_string())),
            }
        }
        ("POST", "/v2/assurance-measure-bindings") => {
            require_any_role(&session, &["auditor", "policy_admin"])?;
            let binding: AssuranceMeasureBinding = parse_json(&request.body)?;
            register_assurance_binding(backend, &binding).map_err(ApiError::unprocessable)?;
            http_json(stream, 201, &binding)
        }
        _ => http_response(stream, 404, r#"{"error":"not_found"}"#)
            .map_err(|error| ApiError::internal(error.to_string())),
    }
}

fn require_any_role(session: &AuthenticatedSession, allowed: &[&str]) -> Result<(), ApiError> {
    if session.has_any_role(allowed) {
        Ok(())
    } else {
        Err(ApiError::forbidden("forbidden"))
    }
}

/// Outcome of running a source's AIPL 3 `scenario` blocks on the production evaluator.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct ScenarioReport {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'static str>,
    total: usize,
    failed: usize,
    scenarios: Vec<aipc_decision::scenario::ScenarioResult>,
}

/// Runs the scenarios declared in an AIPL 3 source. Sources in older dialects, which
/// cannot declare scenarios, yield an empty passing report.
fn scenario_report(request: &CompileRequest) -> Result<ScenarioReport, ApiError> {
    let scenarios = if aipl_compiler::v3::is_aipl3(&request.source) {
        let module = aipl_compiler::v3::compile_module(&request.source_name, &request.source)
            .map_err(|errors| {
                ApiError::unprocessable(
                    errors
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("; "),
                )
            })?;
        aipc_decision::scenario::run_scenarios(&module).map_err(ApiError::unprocessable)?
    } else {
        Vec::new()
    };
    let failed = scenarios.iter().filter(|scenario| !scenario.passed).count();
    Ok(ScenarioReport {
        ok: failed == 0,
        error: (failed > 0).then_some("scenario_failed"),
        total: scenarios.len(),
        failed,
        scenarios,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct JobRequest {
    id: String,
    kind: String,
    payload: Value,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DecisionPolicyRegisterInput {
    policy: DecisionPolicy,
    #[serde(default)]
    source_fingerprint: Option<String>,
}

fn read_stdin_json<T: serde::de::DeserializeOwned>() -> Result<T, String> {
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .map_err(|error| error.to_string())?;
    serde_json::from_str(input.trim_start_matches('\u{feff}')).map_err(|error| error.to_string())
}

fn now_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or_default()
}

fn write_failure(request_id: &str, code: &str, detail: &str, exit_code: i32) {
    let locale = std::env::var("AIPC_LOCALE").unwrap_or_else(|_| "en-US".into());
    let localized = message(&locale, "compiler", code, &[("detail", detail)]);
    let result = CompileResult {
        schema_version: COMPILE_PROTOCOL_VERSION.into(),
        request_id: request_id.into(),
        ok: false,
        source_name: "<stdin>".into(),
        source_fingerprint:
            "sha256:0000000000000000000000000000000000000000000000000000000000000000".into(),
        policies: Vec::new(),
        diagnostics: vec![Diagnostic {
            code: code.into(),
            severity: "error".into(),
            message: localized,
            line: 1,
            column: 1,
        }],
    };
    print_json(&result);
    std::process::exit(exit_code);
}

fn print_json(value: &impl serde::Serialize) {
    println!(
        "{}",
        serde_json::to_string(value).expect("JSON serialization")
    );
}
